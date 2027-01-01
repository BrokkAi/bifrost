//! Context-requiring projection from diagnostic-neutral analyzer results.
//!
//! This module deliberately stops at a crate-private match candidate seam.
//! Public `PolicyFinding`/`PolicyRun` assembly owns classification, reporting,
//! and retained-size budgets and is wired here only after those aggregates
//! have been validated.

mod assertion;
pub(super) use assertion::prepared_relational_policy_bindings;
pub(crate) use assertion::{RelationalResidentMode, relational_policy_resident_mode};
pub(crate) use assertion::{
    assertion_subject_selector_query, is_file_set_assertion, relational_binding_query,
};
mod bounded_reachability;
#[cfg(test)]
pub(crate) use bounded_reachability::PHASE_TWO_TEST_HOOK;
mod cvss_evidence;
mod typestate_compilation;

use crate::finding_identity::PolicyFindingIdExt;
pub(crate) use assertion::SubjectQueryBatch;
use assertion::evaluate_assertion_policy;

/// Whether the policy includes an assertion whose subject is a whole file set.
pub(crate) fn policy_has_file_set_assertion(policy: &LoadedPolicy) -> bool {
    match &policy.definition().analysis {
        PolicyAnalysis::Assertion { spec } => assertion::asserts_over_a_file_set(spec),
        _ => false,
    }
}

/// Whether all assertions describe the whole file set.
pub(crate) fn policy_has_only_file_set_assertions(policy: &LoadedPolicy) -> bool {
    match &policy.definition().analysis {
        PolicyAnalysis::Assertion { spec } => assertion::asserts_only_over_a_file_set(spec),
        _ => false,
    }
}

/// Fence ordinary findings by primary location while retaining file-set findings.
pub(crate) fn fence_resident_findings(
    policy: &LoadedPolicy,
    run: &mut PolicyRun,
    mut contains_path: impl FnMut(&str) -> bool,
    budget: &PolicyBudget,
) -> Result<(), PolicyRunError> {
    run.project_findings(
        |finding| {
            (match (&policy.definition().analysis, finding.evidence()) {
                (
                    PolicyAnalysis::Assertion { spec },
                    PolicyFindingEvidence::Assertion { evidence },
                ) => assertion::is_file_set_assertion(spec, evidence.anchor().assert_id()),
                _ => false,
            }) || contains_path(finding.primary().path())
        },
        budget,
    )
}
use bounded_reachability::classify_bounded_forward_reachability;
pub(crate) use bounded_reachability::{
    BoundedForwardReachabilityPlan, BoundedReachabilityEvalOutcome,
};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use cvss_evidence::*;
pub(crate) use typestate_compilation::TypestateCompilationFailure;

/// Test-only panic injection (#15242): the id of the policy whose evaluation
/// panics. Compiled only under `test-support`, never in a shipped build; the
/// real-binary retirement tests need a panic inside the real evaluator.
#[cfg(feature = "test-support")]
pub const PANIC_PROBE_ENV: &str = "BIFROST_DEVTOOLS_PANIC_POLICY";

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use chrono::{DateTime, SecondsFormat};
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};

use brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed as update_hash;

use crate::InconclusiveScope;
use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::Range as AnalyzerRange;
use brokk_bifrost_analysis::analyzer::common::language_for_file;
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
use brokk_bifrost_analysis::analyzer::structural::OwnerRelation;
use brokk_bifrost_analysis::analyzer::structural::edges::EdgeAxis;
use brokk_bifrost_analysis::analyzer::structural::materialization::MaterializationAxis;
use brokk_bifrost_analysis::analyzer::structural::materialization_rows::{
    DeclarationStateRow, MaterializationFileResult, materialization_for_file,
};
use brokk_bifrost_analysis::analyzer::structural::occurrences::OccurrenceClass as InternalOccurrenceClass;
use brokk_bifrost_analysis::analyzer::structural::occurrences::OccurrenceRole;
use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
    EdgeDerivationResult, ReferenceEdgeRow, SelectedInverseEdgeCache, forward_edges_for_file,
    inverse_edges_for_declaration,
};
use brokk_bifrost_analysis::analyzer::structural::rewrite_path::RewriteOutcome;
use brokk_bifrost_analysis::analyzer::structural::rewrite_paths::{
    FileRewritePaths, RewritePathIncompleteReason,
};
use brokk_bifrost_analysis::analyzer::structural::{BoundaryStatus, PrecedenceTier};
use brokk_bifrost_analysis::analyzer::structural::{
    CanonicalIdentity, IDENTITY_PRESERVING_HOPS, OccurrenceFileResult, RoundTripOutcome,
    RouteEndpoint, RouteHopKind, RouteTermination, file_supplies_route_relations,
    identity_routes_from, occurrences_for_file, round_trip_from_site,
};
use brokk_bifrost_analysis::analyzer::structural::{
    NormalizedKind, OccurrenceRow as InternalOccurrenceRow,
    OccurrenceTarget as InternalOccurrenceTarget, canonical_identity_of,
};
use brokk_bifrost_analysis::analyzer::usages::{UsageHitSurface, UsageProof};
use brokk_bifrost_analysis::analyzer::{
    CodeUnit, IAnalyzer, Language, ProjectFile, WorkspaceAnalyzer,
};
use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, RequestMemoryBudget};
use brokk_bifrost_flow_lib::flow_state::{
    FileFlowState, FlowRelation, FlowStateAxis, FlowStateDerivation, FlowSubject, StateEventClass,
    StateEventRow, flow_state_for_file_with_semantic_model_input,
};
use brokk_bifrost_rql_api::engine::wrappers::{
    execute_code_query_detailed_eager_index_in_scope,
    execute_code_query_detailed_eager_index_with_row_family_session_in_scope,
    execute_code_query_unit, execute_code_query_unit_only_in_scope,
};
use brokk_bifrost_rql_api::query::{
    ArityConstraint, BindingOfOptions, CandidateFilter, CodeQuery, CodeQueryPlan,
    CodeQueryPlanSource, CodeQueryResultDetail, CodeQuerySeed, GenerationSiteSeed, OccurrenceSeed,
    Pattern, QueryStep, QueryValueKind, SCHEMA_VERSION, ScopeSeed, exact_path_globs,
};
use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryAmbiguitySite, CodeQueryBinding, CodeQueryCandidateRef, CodeQueryCompletion,
    CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact,
    CodeQueryExecutionWork, CodeQueryGenerationSite, CodeQueryLexicalScope, CodeQueryOccurrence,
    CodeQueryRange, CodeQueryResolutionCandidate, CodeQueryResultItem, CodeQueryResultValue,
    CodeQueryRowScalarRef, CodeQueryStableOwnerCandidate, CodeQueryStableOwnerDerivation,
    DepthBoundStatus, DetailedCodeQueryExportLocalDefinition, DetailedCodeQueryKey, GapReceipt,
};
use brokk_bifrost_rql_api::structural::search::row_family_session::CodeQueryRowFamilySession;
use brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope;
use brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult;
use brokk_bifrost_rql_api::structural::search::unit_rows::{
    UnitRowDirectiveScope, UnitRowEvidence, UnitRowIdentities, UnitRowIdentityCandidate,
    UnitRowItem, UnitRowItemProvenance, UnitRowItemRef, UnitRowItemRefValue, UnitRowItemTerminal,
    UnitRowProvenance, UnitRowProvenanceRef,
};
use std::sync::Arc;

use brokk_bifrost_rql_api::structural::identifier_typos::IdentifierTypoTable;

use super::budget::PolicyBudget;
use super::classification::{
    ClassificationProjection, MAX_REPORT_PROSE_BYTES, OrganizationalRiskAssessment,
    TaintPresentationReducer, normalize_evidence_refs, reduce_finding_classification,
    validate_required_text,
};
use super::cvss::{
    CvssEvidenceBasis, CvssEvidenceContentHash, CvssFindingProjection, CvssMetricEvidence,
    CvssSeverity, CvssValidationError, PolicyOverlayScope, reduce_cvss_for_finding,
};
use super::definition::{
    ASSERTION_SUBJECT_SELECTOR_PATH, AssertionPolicySpec, BindingScopeAssert, BoundaryAssert,
    CanonicalAssert, CvssEnvironmentalOrSupplementalMetric, CvssEvidenceScope, CvssMetric,
    CvssMetricValue, CvssThreatMetric, DeclarationStateAssert, EdgeClassAssert,
    EdgeClassConstraint, EdgeParityAssert, EstablishmentRequirement, FindingSeverity,
    FlowEstablishmentAssert, GenerationAssert, OccurrenceAssert, OriginShapeAssert, PolicyAnalysis,
    PolicyAnalysisType, PolicyAssert, PolicyId, PolicyLevel, PolicyMessageSpec, PolicySeveritySpec,
    ResolutionAssert, RoundTripAssert, RouteAssert, ValueOriginAssert,
};
use super::finding::{
    ArtifactSelectionReason, CertaintyReason, FindingCertainty, FindingCompleteness,
    FindingIncompleteReason, MatchFindingEvidence, ModelAttribution, ModelAttributionContributor,
    ModelAttributionRole, PolicyCapability, PolicyDiagnostic, PolicyDiagnosticCode,
    PolicyDiagnosticImpact, PolicyDiagnosticSeverity, PolicyDiagnostics,
    PolicyExportLocalDefinition, PolicyFailureReason, PolicyFinding, PolicyFindingError,
    PolicyFindingEvidence, PolicyIncompleteReason, PolicyLocationRelationship, PolicyQueryProof,
    PolicyQueryProvenance, PolicyQueryProvenanceStep, PolicyQueryResultRef, PolicyRun,
    PolicyRunCompletion, PolicyRunError, PolicySourceLocation, PolicyWorkMetric, PolicyWorkReport,
    PolicyWorkUnit, ProofMetadata, ProofReason, ProofState, RelatedPolicyLocation,
    ReportValueError, insert_policy_diagnostic_bounded, normalize_policy_diagnostics_bounded,
};
use super::finding_identity::{
    EvidenceRef, FindingIdentityStability, MatchFindingAnchor, MatchResultDomain, OpaqueFindingKey,
    PolicyFindingId, SourceScenarioId, SourceSliceHash, StableSemanticIdentity,
};
use super::future_evidence::{
    FlowFindingEvidence, FutureEvidenceError, TaintFindingEvidence, TypestateFindingEvidence,
    TypestateViolationEvidence,
};
use super::projection::{
    TaintProjectionAuthority, TaintProjectionBatch, TaintProjectionPayload,
    TypestateCompilationHashes, TypestateProjectionAuthority, TypestateProjectionBatch,
    TypestateProjectionPayload, validate_taint_batch, validate_typestate_batch,
};
use super::resolved::{LoadedPolicy, ResolvedTaintPolicySpec, ResolvedTypestatePolicySpec};
use super::retained::RetainedSize;
use super::unit_execution::{
    SeedPartition, UnitAttempt, UnitQueryExecution, UnitReuse, query_slicing_widen_reason,
};
use super::units::{
    PolicyIncrementalContext, PolicyIncrementalRun, PolicyUnitProduct, UnitPartition, WidenReason,
};

const MATCH_SELECTOR_PATH: &str = "/analysis/selector";
const WEAK_KEY_DOMAIN: &[u8] = b"bifrost-policy-match-weak-key/v1";
const DECLARATION_SELECTION_DOMAIN: &[u8] = b"bifrost-policy-declaration-selection/v1";
const CVSS_OVERLAY_HASH_DOMAIN: &[u8] = b"bifrost-policy-cvss-overlay/v1";
const MAX_OVERLAY_ASSUMPTIONS: usize = 64;

// Keep the evaluation's budget available to policy components that create
// scopes. Cross-thread work receives the Arc explicitly.
thread_local! {
    static POLICY_MEMORY_BUDGET: std::cell::RefCell<Option<Arc<ExecutionMemoryBudget>>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) struct PolicyMemoryScope {
    prior: Option<Arc<ExecutionMemoryBudget>>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl PolicyMemoryScope {
    pub(crate) fn install(budget: Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            prior: POLICY_MEMORY_BUDGET.replace(Some(budget)),
            _thread: std::marker::PhantomData,
        }
    }
}

impl Drop for PolicyMemoryScope {
    fn drop(&mut self) {
        POLICY_MEMORY_BUDGET.replace(self.prior.take());
    }
}

pub(crate) fn policy_execution_budget(
    cap: usize,
    request: Option<&Arc<RequestMemoryBudget>>,
) -> Arc<ExecutionMemoryBudget> {
    let parent = request
        .cloned()
        .unwrap_or_else(|| RequestMemoryBudget::new(cap));
    ExecutionMemoryBudget::new(cap, Some(parent))
}

pub(crate) fn policy_memory_budget(max_pipeline_bytes: usize) -> Arc<ExecutionMemoryBudget> {
    POLICY_MEMORY_BUDGET
        .with(|budget| budget.borrow().clone())
        .unwrap_or_else(|| policy_execution_budget(max_pipeline_bytes, None))
}

/// Host context supplied to one policy evaluation.
pub struct PolicyEvaluationContext<'a> {
    /// Conservative candidate priority for retention; grants no acceptance.
    pub acceptance_hint: Option<&'a crate::AcceptanceHint<'a>>,
    pub analyzer: &'a dyn IAnalyzer,
    /// Full workspace semantics for analyses that lower structural matches
    /// into procedure, value, call-site, and heap identities.
    pub workspace: Option<&'a WorkspaceAnalyzer>,
    pub flow_state: &'a brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    pub root_memo:
        Option<&'a brokk_bifrost_rql_api::structural::search::root_memo::TypeFlowRootMemo>,
    pub cancellation: Option<&'a CancellationToken>,
    pub cvss_overlays: &'a [CvssEvaluationOverlay],
    pub organizational_risk: &'a [OrganizationalRiskOverlay],
    /// The units this evaluation may reuse, and the workspace to verify them
    /// against.
    ///
    /// `None` is the ordinary case and is exactly today's evaluation: no
    /// store to look a unit up in, so nothing to reuse and nothing to publish.
    /// A `--diff-base` run with `incremental` on supplies one on both sides.
    pub incremental: Option<&'a PolicyIncrementalContext<'a>>,
    /// The run's known identifier misspellings, from the active rules packs.
    /// Every query the policy executes reports against them; without a table
    /// `js/misspelled-identifier` reports nothing and says so (#10386).
    pub identifier_typos: Option<&'a Arc<IdentifierTypoTable>>,
}

impl PolicyEvaluationContext<'_> {
    pub(crate) fn execution_memory_budget(
        &self,
        budget: &PolicyBudget,
    ) -> Arc<ExecutionMemoryBudget> {
        policy_memory_budget(budget.max_pipeline_bytes())
    }

    pub(crate) fn flow_resources(
        &self,
    ) -> brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources {
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources::from_workspace_state(self.flow_state)
            .with_root_memo(self.root_memo.cloned())
            .with_identifier_typos(self.identifier_typos.cloned())
    }
}

#[derive(Debug, Clone)]
pub enum CvssEvaluationOverlay {
    EnvironmentProfile {
        scope: PolicyOverlayScope,
        evidence: CvssEnvironmentOverlayEvidence,
    },
    ThreatFeed {
        scope: PolicyOverlayScope,
        evidence: CvssThreatOverlayEvidence,
    },
    AnalystOverride {
        scope: PolicyOverlayScope,
        evidence: CvssAnalystOverlayEvidence,
    },
}

#[derive(Debug, Clone)]
pub struct OrganizationalRiskOverlay {
    pub scope: PolicyOverlayScope,
    pub assessment: OrganizationalRiskAssessment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CvssExternalArtifactHash([u8; 32]);

impl CvssExternalArtifactHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for CvssExternalArtifactHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}

impl Serialize for CvssExternalArtifactHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        crate::serialize_display_value(self, serializer)
    }
}

#[derive(Debug, Clone)]
pub struct CvssOverlayEvidenceMetadata {
    evidence_refs: Vec<super::finding_identity::EvidenceRef>,
    rationale: String,
    assumptions: Vec<String>,
    assessor_or_tool: String,
    assessed_at: String,
    system_scope: CvssEvidenceScope,
    external_artifact_hash: Option<CvssExternalArtifactHash>,
}

impl CvssOverlayEvidenceMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        mut evidence_refs: Vec<super::finding_identity::EvidenceRef>,
        rationale: String,
        mut assumptions: Vec<String>,
        assessor_or_tool: String,
        assessed_at: String,
        system_scope: CvssEvidenceScope,
        external_artifact_hash: Option<CvssExternalArtifactHash>,
    ) -> Result<Self, CvssEvidenceError> {
        normalize_evidence_refs(&mut evidence_refs, true)
            .map_err(|_| CvssEvidenceError::InvalidEvidenceReferences)?;
        validate_required_text(&rationale, MAX_REPORT_PROSE_BYTES)
            .map_err(|_| CvssEvidenceError::InvalidRationale)?;
        if assumptions.len() > MAX_OVERLAY_ASSUMPTIONS {
            return Err(CvssEvidenceError::TooManyAssumptions);
        }
        for assumption in &assumptions {
            validate_required_text(assumption, MAX_REPORT_PROSE_BYTES)
                .map_err(|_| CvssEvidenceError::InvalidAssumption)?;
        }
        assumptions.sort();
        assumptions.dedup();
        validate_required_text(&assessor_or_tool, MAX_REPORT_PROSE_BYTES)
            .map_err(|_| CvssEvidenceError::InvalidAssessorOrTool)?;
        let assessed_at = DateTime::parse_from_rfc3339(&assessed_at)
            .map_err(|_| CvssEvidenceError::InvalidAssessedAt)?
            .to_utc()
            .to_rfc3339_opts(SecondsFormat::AutoSi, true);
        Ok(Self {
            evidence_refs,
            rationale,
            assumptions,
            assessor_or_tool,
            assessed_at,
            system_scope,
            external_artifact_hash,
        })
    }

    pub(crate) fn try_new_metric_evidence(
        &self,
        metric: CvssMetric,
        value: CvssMetricValue,
        basis: CvssEvidenceBasis,
        content_hash: CvssEvidenceContentHash,
    ) -> Result<CvssMetricEvidence, CvssValidationError> {
        CvssMetricEvidence::try_new(
            metric,
            value,
            basis,
            self.evidence_refs.clone(),
            self.rationale.clone(),
            self.assumptions.clone(),
            self.assessor_or_tool.clone(),
            Some(self.assessed_at.clone()),
            self.system_scope,
            content_hash,
        )
    }

    pub fn assessed_at(&self) -> &str {
        &self.assessed_at
    }

    pub const fn system_scope(&self) -> CvssEvidenceScope {
        self.system_scope
    }

    pub const fn external_artifact_hash(&self) -> Option<CvssExternalArtifactHash> {
        self.external_artifact_hash
    }
}

macro_rules! define_overlay_evidence {
    ($name:ident, $metric:ty, $basis:expr, $wrap:expr) => {
        #[derive(Debug, Clone)]
        pub struct $name {
            metric: $metric,
            value: CvssMetricValue,
            metadata: CvssOverlayEvidenceMetadata,
            content_hash: CvssEvidenceContentHash,
        }

        impl $name {
            pub fn try_new(
                metric: $metric,
                value: CvssMetricValue,
                metadata: CvssOverlayEvidenceMetadata,
            ) -> Result<Self, CvssEvidenceError> {
                let typed_metric: CvssMetric = ($wrap)(metric);
                let content_hash =
                    validate_overlay_evidence($basis, typed_metric, value, &metadata)?;
                Ok(Self {
                    metric,
                    value,
                    metadata,
                    content_hash,
                })
            }

            pub const fn metric(&self) -> $metric {
                self.metric
            }

            pub const fn value(&self) -> &CvssMetricValue {
                &self.value
            }

            pub const fn metadata(&self) -> &CvssOverlayEvidenceMetadata {
                &self.metadata
            }

            pub const fn content_hash(&self) -> CvssEvidenceContentHash {
                self.content_hash
            }
        }
    };
}

define_overlay_evidence!(
    CvssEnvironmentOverlayEvidence,
    CvssEnvironmentalOrSupplementalMetric,
    CvssEvidenceBasis::EnvironmentProfile,
    |metric| CvssMetric::EnvironmentalOrSupplemental { metric }
);
define_overlay_evidence!(
    CvssThreatOverlayEvidence,
    CvssThreatMetric,
    CvssEvidenceBasis::ThreatFeed,
    |metric| CvssMetric::Threat { metric }
);
define_overlay_evidence!(
    CvssAnalystOverlayEvidence,
    CvssMetric,
    CvssEvidenceBasis::AnalystOverride,
    |metric| metric
);

#[derive(Debug)]
pub enum CvssEvidenceError {
    InvalidEvidenceReferences,
    InvalidRationale,
    TooManyAssumptions,
    InvalidAssumption,
    InvalidAssessorOrTool,
    InvalidAssessedAt,
    InvalidMetricEvidence(CvssValidationError),
}

impl fmt::Display for CvssEvidenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEvidenceReferences => formatter.write_str("invalid evidence references"),
            Self::InvalidRationale => formatter.write_str("invalid CVSS overlay rationale"),
            Self::TooManyAssumptions => formatter.write_str("too many CVSS overlay assumptions"),
            Self::InvalidAssumption => formatter.write_str("invalid CVSS overlay assumption"),
            Self::InvalidAssessorOrTool => formatter.write_str("invalid CVSS assessor or tool"),
            Self::InvalidAssessedAt => formatter.write_str("assessed_at must be RFC 3339"),
            Self::InvalidMetricEvidence(error) => {
                write!(formatter, "invalid CVSS evidence: {error}")
            }
        }
    }
}

impl std::error::Error for CvssEvidenceError {}

/// Evaluate one fully loaded policy against a host-supplied analyzer snapshot.
pub trait PolicyEvaluator {
    fn evaluate(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
    ) -> Result<PolicyRun, PolicyRunError>;
}

/// Adapter boundary for the future taint compiler and solver integration.
pub(crate) trait TaintPolicyEvaluator:
    super::projection::sealed::TaintAdapter + Send + Sync
{
    fn evaluate_taint(
        &self,
        authority: &TaintProjectionAuthority,
        policy: &LoadedPolicy,
        spec: &ResolvedTaintPolicySpec,
        context: &PolicyEvaluationContext<'_>,
        budget: &PolicyBudget,
    ) -> TaintProjectionPayload;
}

/// Adapter boundary for the future typestate compiler and solver integration.
pub(crate) trait TypestatePolicyEvaluator:
    super::projection::sealed::TypestateAdapter + Send + Sync
{
    /// Return the exact hashes produced by the in-crate protocol and binding
    /// compilers. This is a trusted compiler claim, not an exhaustion proof.
    fn compilation_hashes(
        &self,
        policy: &LoadedPolicy,
        spec: &ResolvedTypestatePolicySpec,
        context: &PolicyEvaluationContext<'_>,
        subject_scope: CodeQueryExecutionScope<'_>,
        budget: &PolicyBudget,
    ) -> Result<TypestateCompilationHashes, TypestateCompilationFailure>;

    fn evaluate_typestate(
        &self,
        authority: &TypestateProjectionAuthority,
        policy: &LoadedPolicy,
        spec: &ResolvedTypestatePolicySpec,
        context: &PolicyEvaluationContext<'_>,
        budget: &PolicyBudget,
    ) -> TypestateProjectionPayload;

    /// What this adapter's sliced attempt did with its root units, taken once
    /// per evaluation.
    ///
    /// `None` is an adapter that does not partition its work into units at
    /// all, which the caller records as a whole-family run. The default is
    /// `None` because a test fake solves whatever it is asked to and reuses
    /// nothing.
    fn take_unit_attempt(
        &self,
        _policy_id: &PolicyId,
    ) -> Option<(UnitAttempt, Option<WidenReason>)> {
        None
    }
}

/// Built-in match evaluator with optional future-analysis adapters.
pub struct DefaultPolicyEvaluator<'a> {
    subject_batch: Option<&'a SubjectQueryBatch<'a>>,
    anchor_hosts: Option<Arc<crate::anchor_verifier::AnchorHostCache>>,
    taint: Option<&'a dyn TaintPolicyEvaluator>,
    typestate: Option<&'a dyn TypestatePolicyEvaluator>,
    /// Request-selected activation shared by assertion flow derivation and
    /// the installed production adapters.
    semantic_model_input: Option<SemanticModelInput>,
    #[cfg(any(test, feature = "test-support"))]
    store_error_probe: Option<crate::definition::PolicyId>,
}

impl<'a> DefaultPolicyEvaluator<'a> {
    pub const fn new() -> Self {
        Self::with_optional_adapters(None, None)
    }

    const fn with_optional_adapters(
        taint: Option<&'a dyn TaintPolicyEvaluator>,
        typestate: Option<&'a dyn TypestatePolicyEvaluator>,
    ) -> Self {
        let evaluator = Self {
            subject_batch: None,
            anchor_hosts: None,
            taint: None,
            typestate: None,
            semantic_model_input: None,
            #[cfg(any(test, feature = "test-support"))]
            store_error_probe: None,
        };
        let evaluator = match taint {
            Some(adapter) => evaluator.with_taint(adapter),
            None => evaluator,
        };
        match typestate {
            Some(adapter) => evaluator.with_typestate(adapter),
            None => evaluator,
        }
    }

    /// Install the crate-owned taint adapter while preserving any typestate
    /// adapter already configured on this evaluator.
    pub(crate) const fn with_taint(mut self, taint: &'a dyn TaintPolicyEvaluator) -> Self {
        self.taint = Some(taint);
        self
    }

    /// Install the crate-owned typestate adapter while preserving any taint
    /// adapter already configured on this evaluator.
    pub(crate) const fn with_typestate(
        mut self,
        typestate: &'a dyn TypestatePolicyEvaluator,
    ) -> Self {
        self.typestate = Some(typestate);
        self
    }

    pub(crate) fn with_subject_batch(mut self, batch: Option<&'a SubjectQueryBatch<'a>>) -> Self {
        if let Some(batch) = batch {
            if let Some(hosts) = &self.anchor_hosts {
                assert!(
                    Arc::ptr_eq(hosts, &batch.anchor_hosts),
                    "subject batch and evaluator must share the request's host cache"
                );
            } else {
                self.anchor_hosts = Some(batch.anchor_hosts.clone());
            }
        }
        self.subject_batch = batch;
        self
    }

    pub(crate) fn with_anchor_host_cache(
        mut self,
        hosts: Arc<crate::anchor_verifier::AnchorHostCache>,
    ) -> Self {
        if let Some(batch) = self.subject_batch {
            assert!(
                Arc::ptr_eq(&hosts, &batch.anchor_hosts),
                "subject batch and evaluator must share the request's host cache"
            );
        }
        self.anchor_hosts = Some(hosts);
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_store_error_probe(
        mut self,
        policy: Option<crate::definition::PolicyId>,
    ) -> Self {
        self.store_error_probe = policy;
        self
    }

    /// Pin assertion flow derivation to the host's request-level activation.
    pub(crate) fn with_semantic_model_input(mut self, model_input: SemanticModelInput) -> Self {
        self.semantic_model_input = Some(model_input);
        self
    }
}

impl Default for DefaultPolicyEvaluator<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// #10189 and #10198 replace this coarse backstop with causal attribution.
/// The activation gate holds distributed close-match shards. Request-local
/// shards may activate; findings then retain a conservative pack-level marker
/// without changing the run's original completion.
pub(crate) fn apply_approximate_family_backstop(
    run: PolicyRun,
    snapshot: Option<&ActiveSemanticModelSnapshot>,
    budget: &PolicyBudget,
    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    let Some(snapshot) = snapshot else {
        return Ok(run);
    };
    let approximate_count = snapshot
        .active_models()
        .shards
        .iter()
        .filter(|shard| {
            shard.approximate() && shard.manifest.provenance.is_close_match_approximation()
        })
        .map(|shard| shard.matching_evidence.len().max(1))
        .sum::<usize>();
    let contributors = approximate_pack_contributors(snapshot);
    if approximate_count == 0 {
        return Ok(run);
    }
    if contributors.len() != approximate_count {
        return Err(PolicyRunError::ApproximateModelAttributionUnavailable);
    }
    let original_counts = if run.subjects().is_some() {
        crate::finding::finding_record_counts(run.findings())
    } else {
        HashMap::new()
    };
    let mut run = mark_approximate_family_run(run, contributors, budget, hint)?;
    run.reconcile_subject_findings(&original_counts, budget)?;
    Ok(run)
}

/// One read-dependency contributor for each resolved version of each approximate
/// shard whose claim activates. A shard with a missing claim, version, or
/// activation reason contributes nothing; the caller compares the count with
/// the number of approximate shards and refuses on a shortfall.
pub(crate) fn approximate_pack_contributors(
    snapshot: &ActiveSemanticModelSnapshot,
) -> Vec<ModelAttributionContributor> {
    let mut contributors = Vec::new();
    for shard in &snapshot.active_models().shards {
        if !shard.approximate() {
            continue;
        }
        let Some(claim) = shard
            .manifest
            .provenance
            .rust_artifact_approximation
            .as_ref()
        else {
            continue;
        };
        let evidences = if shard.matching_evidence.is_empty() {
            std::slice::from_ref(&shard.matched_evidence)
        } else {
            shard.matching_evidence.as_slice()
        };
        for evidence in evidences {
            let Some(resolved) = evidence
                .package
                .as_ref()
                .and_then(|package| package.version.as_ref())
            else {
                continue;
            };
            let Ok(reason) = ArtifactSelectionReason::new(claim, resolved) else {
                continue;
            };
            contributors.push(ModelAttributionContributor {
                role: ModelAttributionRole::ReadDependency,
                pack_digest: shard.manifest.semantic_sha256.clone(),
                record_id: "active-pack".to_owned(),
                built_from: reason.built_from,
                resolved: reason.resolved,
                direction: reason.direction,
                mismatch_kinds: reason.mismatch_kinds,
                selection_rule_id: reason.selection_rule_id,
                selection_rule_version: reason.selection_rule_version,
            });
        }
    }
    contributors
}

/// Merge `attribution` into whatever `finding` already carries.
fn mark_finding(
    finding: PolicyFinding,
    attribution: &ModelAttribution,
    cap: usize,
    budget: &PolicyBudget,
) -> Result<PolicyFinding, PolicyFindingError> {
    let combined = finding.model_attribution().map_or_else(
        || attribution.clone(),
        |existing| existing.merge(attribution, cap),
    );
    finding.with_model_attribution(Some(combined), budget)
}

fn mark_approximate_family_run(
    mut run: PolicyRun,
    contributors: Vec<ModelAttributionContributor>,
    budget: &PolicyBudget,
    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    if contributors.is_empty() {
        return Ok(run);
    }
    let original = run.take_findings();
    let original_counts = if run.subjects().is_some() {
        crate::finding::finding_record_counts(&original)
    } else {
        HashMap::new()
    };
    // The bounded list is advisory detail. If it does not fit, retain the
    // marker and an omitted lower bound at zero list capacity. Only a
    // budget limit moves on to the next capacity; any other error means the
    // contributors themselves are invalid.
    'caps: for cap in [8, 0] {
        let attribution = ModelAttribution::from_full(contributors.clone(), cap);
        let mut findings = Vec::with_capacity(original.len());
        for finding in &original {
            match mark_finding(finding.clone(), &attribution, cap, budget) {
                Ok(marked) => findings.push(marked),
                Err(error) if error.is_budget_limit_exceeded() => continue 'caps,
                Err(error) => return Err(PolicyRunError::model_attribution_rejected(&error)),
            }
        }
        run.replace_findings(findings);
        if run.validate_against_budget(budget).is_ok() {
            return Ok(run);
        }
    }
    // A marker can be the byte that takes an otherwise fitting run over its
    // aggregate retention budget. The findings arrive in canonical report
    // order; keep the longest prefix of marked findings that fits. Omissions
    // make the run incomplete. Do not replace the whole run with a failure and
    // lose its fitting findings.
    let attribution = ModelAttribution::from_full(contributors, 0);
    // The cap-0 attempt above left its marked findings in `run`; drop them so
    // every probe below copies only the run shell.
    run.replace_findings(original);
    run.omit_optional_detail();
    let minimal = run.take_findings();
    let mut retained = Vec::new();
    let mut omitted = 0u64;
    for finding in minimal {
        match mark_finding(finding, &attribution, 0, budget) {
            Ok(marked) => retained.push(marked),
            Err(error) if error.is_budget_limit_exceeded() => omitted += 1,
            Err(error) => return Err(PolicyRunError::model_attribution_rejected(&error)),
        }
    }
    run.replace_findings(retained);
    run.omit_optional_detail();
    let mut retained = run.take_findings();
    // The run's size grows with every kept finding, so whether a prefix fits
    // is monotone and a binary search finds the longest one. `run` was emptied
    // of findings above, so each probe clones only the run's fixed parts.
    let candidate = |retained: &[PolicyFinding], kept: usize| {
        let mut probe = run.clone();
        probe.replace_findings(retained[..kept].to_vec());
        probe
            .reconcile_subject_findings(&original_counts, budget)
            .ok()?;
        let dropped = omitted + u64::try_from(retained.len() - kept).unwrap_or(u64::MAX);
        probe.add_retention_omitted_findings(dropped);
        if dropped > 0 {
            probe.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
        }
        probe.validate_against_budget(budget).ok().map(|_| probe)
    };
    if let Some(all) = candidate(&retained, retained.len()) {
        return Ok(all);
    }
    let prepared = hint.map(crate::AcceptanceHint::prepare);
    retained.sort_by_cached_key(|finding| {
        crate::acceptance::retention_order(
            prepared.as_ref().map_or(1, |hint| hint.tier(finding)),
            finding,
        )
    });
    let Some(mut best) = candidate(&retained, 0) else {
        return Err(PolicyRunError::RetainedReportBytesExceeded {
            max: budget.max_retained_report_bytes(),
        });
    };
    // `kept` always fits; `rejected` never does.
    let (mut kept, mut rejected) = (0, retained.len());
    while rejected - kept > 1 {
        let middle = kept + (rejected - kept) / 2;
        match candidate(&retained, middle) {
            Some(probe) => {
                kept = middle;
                best = probe;
            }
            None => rejected = middle,
        }
    }
    Ok(best)
}

impl PolicyEvaluator for DefaultPolicyEvaluator<'_> {
    fn evaluate(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
    ) -> Result<PolicyRun, PolicyRunError> {
        self.evaluate_with_seed_scope(policy, context, budget, PolicySeedScope::Whole)
    }
}

enum PolicySeedScope<'a> {
    Whole,
    Explicit(CodeQueryExecutionScope<'a>),
    ResidentSelectedRoots(
        CodeQueryExecutionScope<'a>,
        Option<&'a [Vec<CodeQueryDiagnostic>]>,
    ),
}

/// An observer is useful only when this query can supply an ordinary primary.
pub(crate) fn subject_anchor_verifier(
    policy: &LoadedPolicy,
    hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Option<Arc<crate::anchor_verifier::AnchorVerifier>> {
    let eligible = match &policy.definition().analysis {
        PolicyAnalysis::Match { .. } => compiled_match_query(policy).is_some(),
        PolicyAnalysis::Assertion { spec } if spec.relational.is_none() => {
            assertion::assertion_subject_selector_query(policy).is_some()
                && spec
                    .asserts
                    .iter()
                    .any(|assertion| !is_file_set_assertion(spec, assertion.id().as_str()))
        }
        _ => false,
    };
    eligible
        .then(|| crate::anchor_domain::positive_anchor_languages(policy))
        .flatten()
        .map(|anchor| {
            Arc::new(crate::anchor_verifier::AnchorVerifier::with_host_cache(
                Some(anchor),
                hosts.clone(),
            ))
        })
}

pub(crate) fn observe_primary_scope<'a>(
    scope: CodeQueryExecutionScope<'a>,
    observer: Option<&Arc<crate::anchor_verifier::AnchorVerifier>>,
) -> CodeQueryExecutionScope<'a> {
    match observer {
        Some(observer) if observer.has_anchor() => {
            scope.with_native_producer_observer(observer.clone())
        }
        _ => scope,
    }
}

impl<'a> PolicySeedScope<'a> {
    fn query_scope(&self) -> Option<CodeQueryExecutionScope<'a>> {
        match self {
            Self::Whole => None,
            Self::Explicit(scope) | Self::ResidentSelectedRoots(scope, _) => Some(scope.clone()),
        }
    }

    fn with_execution_memory_budget(self, budget: Arc<ExecutionMemoryBudget>) -> Self {
        match self {
            Self::Whole => Self::Whole,
            Self::Explicit(scope) => Self::Explicit(scope.with_execution_memory_budget(budget)),
            Self::ResidentSelectedRoots(scope, snapshot) => {
                Self::ResidentSelectedRoots(scope.with_execution_memory_budget(budget), snapshot)
            }
        }
    }
}

impl DefaultPolicyEvaluator<'_> {
    /// Assemble the output-independent parts of a certified empty run without
    /// executing a query or consulting policy evaluation units.
    pub(crate) fn assemble_certified_disjoint(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &PolicyBudget,
    ) -> Result<PolicyRun, PolicyRunError> {
        let run = if matches!(policy.definition().analysis, PolicyAnalysis::Match { .. }) {
            let evaluated = match match_policy_query(policy) {
                Ok(query) => {
                    let mut evaluated = match executable_match_query(query, budget) {
                        Ok(_) => EvaluatedMatchPolicy {
                            candidates: Vec::new(),
                            completion: PolicyRunCompletion::Complete,
                            diagnostics: PolicyDiagnostics::default(),
                            diagnostics_truncated: false,
                            work: PolicyWorkReport::default(),
                        },
                        Err(refusal) => refusal.into_run(budget),
                    };
                    append_match_guard_load_notes(policy, &mut evaluated);
                    evaluated
                }
                Err(refusal) => refusal.into_run(budget),
            };
            assemble_match_run(
                policy,
                evaluated,
                context.cvss_overlays,
                context.organizational_risk,
                budget,
                context.acceptance_hint,
            )?
        } else if let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis {
            let plan = spec
                .relational
                .as_ref()
                .expect("certified disjoint assertion is relational");
            assertion::assemble_certified_relational_assertion(
                policy,
                plan,
                budget,
                context.acceptance_hint,
            )?
        } else {
            unreachable!("certified disjoint dispatch requires a match or assertion policy")
        };
        let activation = self
            .semantic_model_input
            .clone()
            .unwrap_or_else(|| SemanticModelInput::capture(context.analyzer));
        apply_approximate_family_backstop(
            run,
            activation.snapshot().map(Arc::as_ref),
            budget,
            context.acceptance_hint,
        )
    }

    /// Evaluate one policy over an explicit seed scope.
    ///
    /// Scoped policy runs intentionally do not use incremental units or the
    /// subject-query batch: both cache whole-workspace questions. The scope is
    /// applied only to the policy's subject/binding query; assertion row-family
    /// and dependency queries retain their existing full-workspace behavior.
    pub(crate) fn evaluate_in_scope(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
        execution_scope: CodeQueryExecutionScope<'_>,
    ) -> Result<PolicyRun, PolicyRunError> {
        self.evaluate_with_seed_scope(
            policy,
            context,
            budget,
            PolicySeedScope::Explicit(execution_scope),
        )
    }

    pub(crate) fn evaluate_resident_selected_roots(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
        seed_files: &[ProjectFile],
        workspace_files: &[ProjectFile],
        snapshot_diagnostics: Option<&[Vec<CodeQueryDiagnostic>]>,
    ) -> Result<PolicyRun, PolicyRunError> {
        self.evaluate_with_seed_scope(
            policy,
            context,
            budget,
            PolicySeedScope::ResidentSelectedRoots(
                CodeQueryExecutionScope::for_seed_files(seed_files, workspace_files),
                snapshot_diagnostics,
            ),
        )
    }

    fn evaluate_with_seed_scope(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
        seed_scope: PolicySeedScope<'_>,
    ) -> Result<PolicyRun, PolicyRunError> {
        let memory_budget = context.execution_memory_budget(budget);
        let _memory_scope = PolicyMemoryScope::install(Arc::clone(&memory_budget));
        let seed_scope = seed_scope.with_execution_memory_budget(memory_budget);
        fn evaluate_family(
            evaluator: &DefaultPolicyEvaluator<'_>,
            policy: &LoadedPolicy,
            context: &PolicyEvaluationContext<'_>,
            budget: &mut PolicyBudget,
            seed_scope: PolicySeedScope<'_>,
        ) -> Result<PolicyRun, PolicyRunError> {
            let scoped = !matches!(seed_scope, PolicySeedScope::Whole);
            let anchor_hosts = evaluator
                .anchor_hosts
                .clone()
                .unwrap_or_else(|| crate::anchor_verifier::AnchorHostCache::new(None));
            let host_budget = *budget;
            let activation_read = evaluator
                .semantic_model_input
                .clone()
                .unwrap_or_else(|| SemanticModelInput::capture(context.analyzer));
            let activation_snapshot = activation_read.snapshot();
            if scoped && !policy_supports_execution_scope(policy) {
                return unsupported_scoped_policy_run(policy, &host_budget);
            }
            // Every family accounts for itself. The families that are sliced record
            // their own attempt, whether or not it widened; the rest state here
            // that they were evaluated whole rather than being absent from the
            // review.
            if !scoped
                && let Some(incremental) = context.incremental
                && !evaluates_by_unit(&policy.definition().analysis)
                && !incremental.has_run(&policy.definition().metadata.id)
            {
                incremental.record_run(PolicyIncrementalRun::whole_family(
                    policy.definition().metadata.id.clone(),
                ));
            }
            match &policy.definition().analysis {
                PolicyAnalysis::Match { .. } => apply_approximate_family_backstop(
                    evaluate_match_policy(
                        policy,
                        context,
                        &host_budget,
                        (!scoped).then_some(evaluator.subject_batch).flatten(),
                        seed_scope.query_scope(),
                        &anchor_hosts,
                    )?,
                    activation_snapshot.map(Arc::as_ref),
                    &host_budget,
                    context.acceptance_hint,
                ),
                PolicyAnalysis::Assertion { spec } => apply_approximate_family_backstop(
                    evaluate_assertion_policy(
                        policy,
                        spec,
                        context,
                        &host_budget,
                        activation_read.clone(),
                        (!scoped).then_some(evaluator.subject_batch).flatten(),
                        &seed_scope,
                        &anchor_hosts,
                    )?,
                    activation_snapshot.map(Arc::as_ref),
                    &host_budget,
                    context.acceptance_hint,
                ),
                // Flow executes the production taint pipeline over the same
                // resolved model with one internal label (#2436); only the run's
                // analysis type and the finding evidence variant differ.
                PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. } => {
                    let analysis_type = policy.definition().analysis.analysis_type();
                    let Some(spec) = policy.resolved_taint() else {
                        return failed_policy_run(
                            policy,
                            analysis_type,
                            "loaded policy is missing its resolved taint-shaped analysis specification",
                            &host_budget,
                        );
                    };
                    match evaluator.taint {
                        Some(adapter) => {
                            let authority = match TaintProjectionAuthority::from_loaded(policy) {
                                Ok(authority) => authority,
                                Err(_) => {
                                    return failed_policy_run(
                                        policy,
                                        analysis_type,
                                        "taint projection authority could not be derived from the loaded policy",
                                        &host_budget,
                                    );
                                }
                            };
                            let payload = adapter.evaluate_taint(
                                &authority,
                                policy,
                                spec,
                                context,
                                &host_budget,
                            );
                            let composed = matches!(
                                payload.engine.as_ref(),
                                Some(super::taint_policy::TaintEngine::Composition)
                            );
                            let batch = authority.seal_batch(payload);
                            let run = assemble_taint_projection_batch(
                                policy,
                                &authority,
                                batch,
                                context,
                                &host_budget,
                            )?;
                            if composed {
                                apply_approximate_family_backstop(
                                    run,
                                    activation_snapshot.map(Arc::as_ref),
                                    &host_budget,
                                    context.acceptance_hint,
                                )
                            } else {
                                Ok(run)
                            }
                        }
                        None => unsupported_policy_run(
                            policy,
                            analysis_type,
                            PolicyCapability::TaintEvaluation,
                            "taint-shaped policy evaluation requires an installed taint adapter",
                            &host_budget,
                        ),
                    }
                }
                PolicyAnalysis::Typestate { .. } => {
                    let run = evaluator.evaluate_typestate_policy(
                        policy,
                        &PolicyEvaluationContext {
                            incremental: if scoped { None } else { context.incremental },
                            ..*context
                        },
                        seed_scope
                            .query_scope()
                            .unwrap_or_else(CodeQueryExecutionScope::whole_workspace)
                            .with_execution_memory_budget(context.execution_memory_budget(budget))
                            .with_refusal_subject_limit(Some(
                                budget.max_related_locations_per_finding(),
                            )),
                        budget,
                        host_budget,
                    );
                    // The typestate family accounts for its own attempt on every
                    // path, including the ones that never reach the adapter: a
                    // policy missing from the review would change the review's
                    // retained size between a reusing run and the forced-full run
                    // it must equal byte for byte.
                    if !scoped && let Some(incremental) = context.incremental {
                        let policy_id = policy.definition().metadata.id.clone();
                        let review = match evaluator
                            .typestate
                            .and_then(|adapter| adapter.take_unit_attempt(&policy_id))
                        {
                            Some((attempt, reason)) => attempt.into_run(policy_id, reason),
                            None => PolicyIncrementalRun::whole_family(policy_id),
                        };
                        note_incremental_run(&review, incremental);
                        incremental.record_run(review);
                    }
                    apply_approximate_family_backstop(
                        run?,
                        activation_snapshot.map(Arc::as_ref),
                        &host_budget,
                        context.acceptance_hint,
                    )
                }
            }
        }
        self.evaluate_with_policy_completion(policy, context, budget, |budget| {
            evaluate_family(self, policy, context, budget, seed_scope)
        })
    }

    fn evaluate_with_policy_completion<T: From<PolicyRun>>(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        budget: &mut PolicyBudget,
        evaluate: impl FnOnce(&mut PolicyBudget) -> Result<T, PolicyRunError>,
    ) -> Result<T, PolicyRunError> {
        let completion = Arc::new(
            brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner::default(),
        );
        let _completion = completion.install_policy_evaluation();
        let _policy_scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_policy_evaluation(
                context.analyzer,
            );
        let evaluated = evaluate(budget);
        #[cfg(feature = "test-support")]
        if std::env::var(PANIC_PROBE_ENV)
            .is_ok_and(|probe| probe == policy.definition().metadata.id.as_str())
        {
            panic!(
                "injected policy panic ({PANIC_PROBE_ENV}) in {}",
                policy.definition().metadata.id.as_str()
            );
        }
        #[cfg(any(test, feature = "test-support"))]
        if self.store_error_probe.as_ref() == Some(&policy.definition().metadata.id) {
            context.analyzer.record_query_failure(
                brokk_bifrost_analysis::analyzer::store::StoreError::new("injected policy read"),
            );
        }
        if let Some(incremental) = context.incremental {
            incremental.complete_policy_publications(&completion);
        }
        let errors = completion.errors();
        if errors.is_empty() {
            return evaluated;
        }
        let policy_id = policy.definition().metadata.id.clone();
        let causes: Vec<_> = errors.iter().map(|error| error.error()).collect();
        // The bounded, escaped message and fixed family are valid report prose;
        // there are no source locations or related entries to validate.
        let diagnostic = PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::InternalError {
                cause: crate::finding::PolicyInternalErrorCause::StoreRead,
                policy_id: policy_id.clone(),
                error: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!("{causes:?}"),
                    format_args!("store read failures"),
                    causes.iter(),
                )
                .into_string(),
            },
            PolicyDiagnosticSeverity::Error,
            PolicyDiagnosticImpact::RunFailed,
            crate::finding::safe_report_text(
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!("policy {policy_id}: {causes:?}"),
                    format_args!("policy {policy_id}: store read failures"),
                    causes.iter(),
                )
                .into_string(),
            ),
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .expect("a bounded store-failure diagnostic has valid report prose");
        let run = PolicyRun::try_new(
            policy.definition().metadata.certainty_reason.as_deref(),
            policy_id,
            policy.semantic_hash(),
            policy.definition().analysis.analysis_type(),
            PolicyRunCompletion::Failed {
                reasons: vec![crate::finding::PolicyFailureReason::InternalInvariant],
            },
            Vec::new(),
            vec![diagnostic],
            false,
            PolicyWorkReport::default(),
            budget,
        )?;
        completion.acknowledge();
        Ok(run.into())
    }
}

/// Whether a match policy reads only file-local facts.
pub(crate) fn policy_uses_only_file_facts(policy: &LoadedPolicy) -> bool {
    match_policy_query(policy).is_ok_and(|query| query.plan.source.uses_only_file_facts())
}

/// Whether authored starting queries can honor an explicit seed scope.
/// Match and Assertion queries use their existing scope support; Typestate
/// requires scope-aware subject sources whose rows stay in their seed file.
/// Auxiliary event, terminal and dependency queries keep whole-workspace visibility.
pub(crate) fn policy_supports_execution_scope(policy: &LoadedPolicy) -> bool {
    match &policy.definition().analysis {
        PolicyAnalysis::Match { .. } => policy
            .resolved_selectors()
            .iter()
            .find(|selector| selector.path.as_str() == MATCH_SELECTOR_PATH)
            .and_then(|selector| selector.as_query().map(|(_, query)| query))
            .is_some_and(query_supports_execution_scope),
        PolicyAnalysis::Assertion { spec } => match &spec.relational {
            Some(plan) => plan.bindings.iter().all(|binding| {
                assertion::relational_binding_query(policy, binding)
                    .is_ok_and(query_supports_execution_scope)
            }),
            None => policy
                .resolved_selectors()
                .iter()
                .find(|selector| selector.path.as_str() == ASSERTION_SUBJECT_SELECTOR_PATH)
                .and_then(|selector| selector.as_query().map(|(_, query)| query))
                .is_some_and(query_supports_execution_scope),
        },
        PolicyAnalysis::Typestate { .. } => policy.resolved_typestate().is_some_and(|spec| {
            !spec.subjects.is_empty()
                && spec.subjects.iter().all(|subject| {
                    policy
                        .resolved_selectors()
                        .iter()
                        .find(|selector| selector.path == subject.selector_path)
                        .and_then(|selector| selector.as_query().map(|(_, query)| query))
                        .is_some_and(|query| {
                            query_supports_execution_scope(query)
                                && brokk_bifrost_rql_api::query::partition::PlanPartitioning::restricts_to_seed_file(&query.plan)
                        })
                })
        }),
        PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. } => false,
    }
}

fn query_supports_execution_scope(query: &CodeQuery) -> bool {
    query_plan_source_supports_execution_scope(&query.plan.source)
}

/// Typed eligibility of one policy for resident selected-roots execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResidentSelectedRootsEligibility {
    /// Query seeds may be restricted to the resident selection `S`.
    /// File-local set operands use the same seeds, while dependencies and
    /// workspace preparation see the whole workspace `U`.
    Eligible,
    BoundedForwardReachability(BoundedForwardReachabilityPlan),
    /// Must evaluate whole over `U` with typed resident-fallback attribution.
    WholeFallback(ResidentSelectedRootsFallbackReason),
}

/// Typed reason why a policy stays whole-workspace under a resident
/// selected-roots request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResidentSelectedRootsFallbackReason {
    TaintAnalysis,
    FlowAnalysis,
    TypestateAnalysis,
    RelationalAssertion,
    AssertionOverFileSet,
    AssertionSubjectMayLeaveSeedFile,
    MissingOrInvalidSelectorQuery,
    NonPositiveRootSource,
    PlanCrossesSeeds(brokk_bifrost_rql_api::query::partition::PlanWidenDetail),
}

impl ResidentSelectedRootsFallbackReason {
    pub(crate) fn description(self) -> String {
        match self {
            Self::TaintAnalysis => {
                "resident selected-roots fallback: taint policies evaluate over the whole workspace"
                    .to_owned()
            }
            Self::FlowAnalysis => {
                "resident selected-roots fallback: flow policies evaluate over the whole workspace"
                    .to_owned()
            }
            Self::TypestateAnalysis => {
                "resident selected-roots fallback: typestate policies evaluate over the whole workspace"
                    .to_owned()
            }
            Self::RelationalAssertion => {
                "resident selected-roots fallback: relational assertion lacks a file-isolation proof"
                    .to_owned()
            }
            Self::AssertionOverFileSet => {
                "resident selected-roots fallback: file-set assertion policies evaluate over the whole workspace"
                    .to_owned()
            }
            Self::AssertionSubjectMayLeaveSeedFile => {
                "resident selected-roots fallback: assertion subject query is not restricted to its seed file"
                    .to_owned()
            }
            Self::MissingOrInvalidSelectorQuery => {
                "resident selected-roots fallback: policy selector query is unavailable for root restriction"
                    .to_owned()
            }
            Self::NonPositiveRootSource => {
                "resident selected-roots fallback: query uses a non-positive or compound root source"
                    .to_owned()
            }
            Self::PlanCrossesSeeds(detail) => format!(
                "resident selected-roots fallback: query plan crosses seed files ({})",
                detail.stable_label()
            ),
        }
    }
}

/// Classify whether `policy` may restrict its seed queries to a resident
/// selection `S` while keeping dependencies and workspace preparation over `U`.
///
/// Eligible selectors are typed positive and file-local set-tree `Match`
/// queries, proven per-file positive assertion subjects, and relational
/// assertions with file-isolating keys and a value-local or presence-only proof.
pub(crate) fn classify_resident_selected_roots_eligibility(
    policy: &LoadedPolicy,
) -> ResidentSelectedRootsEligibility {
    match &policy.definition().analysis {
        PolicyAnalysis::Match { .. } => match match_policy_query(policy) {
            Ok(query) => classify_bounded_forward_reachability(policy).map_or_else(
                || classify_resident_selected_roots_query(query),
                ResidentSelectedRootsEligibility::BoundedForwardReachability,
            ),
            Err(_) => ResidentSelectedRootsEligibility::WholeFallback(
                ResidentSelectedRootsFallbackReason::MissingOrInvalidSelectorQuery,
            ),
        },
        PolicyAnalysis::Assertion { spec } => {
            if spec.relational.is_some() {
                return if relational_policy_resident_mode(policy)
                    != RelationalResidentMode::Unsupported
                {
                    ResidentSelectedRootsEligibility::Eligible
                } else {
                    ResidentSelectedRootsEligibility::WholeFallback(
                        ResidentSelectedRootsFallbackReason::RelationalAssertion,
                    )
                };
            }
            if assertion::asserts_over_a_file_set(spec) {
                return ResidentSelectedRootsEligibility::WholeFallback(
                    ResidentSelectedRootsFallbackReason::AssertionOverFileSet,
                );
            }
            let Some(subject_query) = assertion::assertion_subject_selector_query(policy) else {
                return ResidentSelectedRootsEligibility::WholeFallback(
                    ResidentSelectedRootsFallbackReason::MissingOrInvalidSelectorQuery,
                );
            };
            if !brokk_bifrost_rql_api::query::partition::PlanPartitioning::restricts_to_seed_file(
                &subject_query.plan,
            ) {
                return ResidentSelectedRootsEligibility::WholeFallback(
                    ResidentSelectedRootsFallbackReason::AssertionSubjectMayLeaveSeedFile,
                );
            }
            // A file-local Except can pass the assertion subject check.
            // Assertion subjects still require a positive seed source.
            if !query_has_only_positive_per_seed_sources(&subject_query.plan) {
                return ResidentSelectedRootsEligibility::WholeFallback(
                    ResidentSelectedRootsFallbackReason::NonPositiveRootSource,
                );
            }
            classify_resident_selected_roots_query(subject_query)
        }
        PolicyAnalysis::Taint { .. } => ResidentSelectedRootsEligibility::WholeFallback(
            ResidentSelectedRootsFallbackReason::TaintAnalysis,
        ),
        PolicyAnalysis::Flow { .. } => ResidentSelectedRootsEligibility::WholeFallback(
            ResidentSelectedRootsFallbackReason::FlowAnalysis,
        ),
        PolicyAnalysis::Typestate { .. } => ResidentSelectedRootsEligibility::WholeFallback(
            ResidentSelectedRootsFallbackReason::TypestateAnalysis,
        ),
    }
}

fn classify_resident_selected_roots_query(query: &CodeQuery) -> ResidentSelectedRootsEligibility {
    use super::units::WidenReason;
    use brokk_bifrost_rql_api::query::partition::PlanPartitioning;
    use brokk_bifrost_rql_api::query::partition::PlanWidenDetail;

    if PlanPartitioning::is_resident_selected_roots_file_local(&query.plan) {
        return ResidentSelectedRootsEligibility::Eligible;
    }

    if !query_has_only_positive_per_seed_sources(&query.plan) {
        return ResidentSelectedRootsEligibility::WholeFallback(
            ResidentSelectedRootsFallbackReason::NonPositiveRootSource,
        );
    }
    if let Some(widen) = super::unit_execution::query_slicing_widen_reason(query) {
        match widen.reason {
            WidenReason::WorkspacePreparationRequired => {
                // Workspace preparation still runs over U; verify the plan
                // itself does not also cross seeds before restricting roots to S.
                if let PlanPartitioning::Whole(detail) = PlanPartitioning::classify(&query.plan) {
                    if detail == PlanWidenDetail::UnionNonProjectSuffix
                        && PlanPartitioning::is_resident_selected_roots_union(&query.plan)
                    {
                        return ResidentSelectedRootsEligibility::Eligible;
                    }
                    return ResidentSelectedRootsEligibility::WholeFallback(
                        ResidentSelectedRootsFallbackReason::PlanCrossesSeeds(detail),
                    );
                }
            }
            WidenReason::PlanCrossesSeeds
                if widen.detail == PlanWidenDetail::UnionNonProjectSuffix
                    && PlanPartitioning::is_resident_selected_roots_union(&query.plan) =>
            {
                return ResidentSelectedRootsEligibility::Eligible;
            }
            WidenReason::PlanCrossesSeeds => {
                return ResidentSelectedRootsEligibility::WholeFallback(
                    ResidentSelectedRootsFallbackReason::PlanCrossesSeeds(widen.detail),
                );
            }
            _ => {
                return ResidentSelectedRootsEligibility::WholeFallback(
                    ResidentSelectedRootsFallbackReason::PlanCrossesSeeds(widen.detail),
                );
            }
        }
    }
    match PlanPartitioning::classify(&query.plan) {
        PlanPartitioning::BySeed
        | PlanPartitioning::BySeedUnion
        | PlanPartitioning::BySeedSetUnion => ResidentSelectedRootsEligibility::Eligible,
        PlanPartitioning::Whole(PlanWidenDetail::UnionNonProjectSuffix)
            if PlanPartitioning::is_resident_selected_roots_union(&query.plan) =>
        {
            ResidentSelectedRootsEligibility::Eligible
        }
        PlanPartitioning::Whole(detail) => ResidentSelectedRootsEligibility::WholeFallback(
            ResidentSelectedRootsFallbackReason::PlanCrossesSeeds(detail),
        ),
        PlanPartitioning::BySeedExcept | PlanPartitioning::Prefix { .. } => {
            ResidentSelectedRootsEligibility::WholeFallback(
                ResidentSelectedRootsFallbackReason::NonPositiveRootSource,
            )
        }
    }
}

fn query_has_only_positive_per_seed_sources(
    plan: &brokk_bifrost_rql_api::query::CodeQueryPlan,
) -> bool {
    use brokk_bifrost_rql_api::query::SetOperator;

    let mut pending = vec![plan];
    while let Some(current) = pending.pop() {
        match &current.source {
            CodeQueryPlanSource::Seed(_)
            | CodeQueryPlanSource::Occurrences(_)
            | CodeQueryPlanSource::Scopes(_)
            | CodeQueryPlanSource::Bindings(_)
            | CodeQueryPlanSource::Paths(_)
            | CodeQueryPlanSource::GenerationSites(_)
            | CodeQueryPlanSource::Exports(_) => {}
            CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                branches,
            } => {
                pending.extend(branches);
            }
            CodeQueryPlanSource::Set {
                op: SetOperator::Except | SetOperator::Intersect,
                ..
            }
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_)
            | CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::DependencyEvidence(_) => return false,
        }
    }
    true
}

/// Typed coverage gap for one resident-selected path that was not present in
/// `analyzed_files()` yet falls within an eligible policy's positive-root domain.
#[derive(Debug, Clone)]
pub(crate) struct ResidentSelectedRootGap {
    pub(crate) code: CodeQueryDiagnosticCode,
    pub(crate) message: String,
    pub(crate) reason: PolicyIncompleteReason,
}

/// The analyzer's ownership includes C++ fragments with no native extension.
pub(super) fn resident_file_language(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Option<Language> {
    let lexical = language_for_file(file);
    if lexical != Language::None {
        return Some(lexical);
    }
    analyzer
        .structural_fact_providers()
        .iter()
        .find(|provider| provider.structural_claims_file(file))
        .map(|provider| provider.structural_language())
}

/// Collect typed coverage gaps for any selected root in `unindexed_paths` that
/// is covered by `policy`'s positive-root query domain (language + path globs)
/// or is absent from the workspace generation altogether.
///
/// Out-of-domain workspace files (for example, `README.md` for a Rust Match
/// policy, or a `.erb` template for a Rust-only policy) produce no gap.
pub(crate) fn resident_selected_root_gaps<'a>(
    policy: &LoadedPolicy,
    unindexed_paths: impl IntoIterator<Item = &'a WorkspaceRelativePath>,
    project_root: &std::path::Path,
    active_languages: &BTreeSet<Language>,
    unindexed_source_languages: &HashMap<WorkspaceRelativePath, BTreeSet<Language>>,
    workspace_all_rel_paths: Option<&std::collections::HashSet<WorkspaceRelativePath>>,
    fallback_output: bool,
) -> Vec<ResidentSelectedRootGap> {
    let mut unindexed_paths = unindexed_paths.into_iter().peekable();
    if unindexed_paths.peek().is_none() {
        return Vec::new();
    }
    let mut unknown = false;
    let leaves = match &policy.definition().analysis {
        PolicyAnalysis::Match { .. } => match match_policy_query(policy) {
            Ok(query) => selected_gap_leaf_domains(&query.plan, fallback_output, &mut unknown),
            Err(_) => {
                unknown = true;
                Vec::new()
            }
        },
        PolicyAnalysis::Assertion { spec } => match &spec.relational {
            Some(plan) => plan
                .bindings
                .iter()
                .flat_map(
                    |binding| match assertion::relational_binding_query(policy, binding) {
                        Ok(query) => {
                            selected_gap_leaf_domains(&query.plan, fallback_output, &mut unknown)
                        }
                        Err(_) => {
                            unknown = true;
                            Vec::new()
                        }
                    },
                )
                .collect(),
            None => match assertion::assertion_subject_selector_query(policy) {
                Some(query) => {
                    selected_gap_leaf_domains(&query.plan, fallback_output, &mut unknown)
                }
                None => {
                    unknown = true;
                    Vec::new()
                }
            },
        },
        _ => {
            unknown = true;
            Vec::new()
        }
    };
    // Restricted execution already has its established behavior. Fallbacks
    // need an explicit unknown when an output domain cannot be established.
    unknown &= fallback_output;
    if leaves.is_empty() && !unknown {
        return Vec::new();
    }

    let mut gaps = Vec::new();
    // Test all leaves together so overlapping bindings report each gap once.
    for path in unindexed_paths {
        let rel = path.as_str();
        let ext = std::path::Path::new(rel)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let embedded_languages: Vec<_> = ext
            .as_deref()
            .map(|extension| {
                Language::ANALYZABLE
                    .into_iter()
                    .filter(|lang| {
                        lang.reference_only_sibling_extensions()
                            .contains(&extension)
                    })
                    .collect()
            })
            .unwrap_or_default();
        if unknown {
            let source = !embedded_languages.is_empty()
                || language_for_file(&ProjectFile::new(project_root, rel)) != Language::None
                || unindexed_source_languages
                    .get(path)
                    .is_some_and(|languages| !languages.is_empty());
            let present = workspace_all_rel_paths.is_some_and(|all| all.contains(path));
            if source || !present {
                gaps.push(ResidentSelectedRootGap {
                    code: CodeQueryDiagnosticCode::PathDerivationIncomplete,
                    message: format!("selected-file coverage could not be established for `{rel}`"),
                    reason: PolicyIncompleteReason::CapabilityIncomplete,
                });
            }
            continue;
        }
        if !embedded_languages.is_empty() {
            let extension = ext.as_deref().unwrap_or("");
            for &embed_lang in &embedded_languages {
                let covered = leaves.iter().any(|(langs, globs)| {
                    globs.matches(rel) && (langs.is_empty() || langs.contains(&embed_lang))
                });
                if covered {
                    gaps.push(ResidentSelectedRootGap {
                        code: CodeQueryDiagnosticCode::MissingStructuralAdapter,
                        message: format!(
                            "no adapter reads {} code embedded in .{extension} files; {rel} was not searched",
                            embed_lang.config_label()
                        ),
                        reason: PolicyIncompleteReason::CapabilityIncomplete,
                    });
                }
            }
        }

        let lexical_language = language_for_file(&ProjectFile::new(project_root, rel));
        let mut file_languages = unindexed_source_languages
            .get(path)
            .cloned()
            .unwrap_or_default();
        if lexical_language != Language::None {
            file_languages.insert(lexical_language);
        }
        for file_language in &file_languages {
            let covered = leaves.iter().any(|(langs, globs)| {
                globs.matches(rel) && (langs.is_empty() || langs.contains(file_language))
            });
            if covered {
                if !active_languages.contains(file_language) {
                    gaps.push(ResidentSelectedRootGap {
                        code: CodeQueryDiagnosticCode::MissingStructuralAdapter,
                        message: format!(
                            "selected root `{rel}` ({}) has no active analyzer in this workspace generation",
                            file_language.config_label()
                        ),
                        reason: PolicyIncompleteReason::CapabilityIncomplete,
                    });
                } else {
                    gaps.push(ResidentSelectedRootGap {
                        code: CodeQueryDiagnosticCode::PathDerivationIncomplete,
                        message: format!(
                            "selected root `{rel}` ({}) was not analyzed in this workspace generation",
                            file_language.config_label()
                        ),
                        reason: PolicyIncompleteReason::CapabilityIncomplete,
                    });
                }
            }
        }
        if !file_languages.is_empty() || !embedded_languages.is_empty() {
            continue;
        }

        // Non-analyzable, non-embedding path: if it exists in the workspace
        // (e.g. README.md, Cargo.toml), it is simply outside a code policy's
        // domain. If it is absent from the workspace generation altogether,
        // fail closed when the policy's path scope matches it.
        let present_in_workspace = workspace_all_rel_paths.is_some_and(|all| all.contains(path));
        if !present_in_workspace && leaves.iter().any(|(_, globs)| globs.matches(rel)) {
            gaps.push(ResidentSelectedRootGap {
                code: CodeQueryDiagnosticCode::PathDerivationIncomplete,
                message: format!(
                    "selected root `{rel}` is absent from the workspace generation and was not searched"
                ),
                reason: PolicyIncompleteReason::CapabilityIncomplete,
            });
        }
    }
    gaps
}

fn positive_seed_leaf_domains(
    plan: &brokk_bifrost_rql_api::query::CodeQueryPlan,
) -> Vec<(&[Language], &brokk_bifrost_rql_api::query::QueryPathScope)> {
    selected_gap_leaf_domains(plan, false, &mut false)
}

fn selected_gap_leaf_domains<'a>(
    plan: &'a brokk_bifrost_rql_api::query::CodeQueryPlan,
    fallback_output: bool,
    unknown: &mut bool,
) -> Vec<(
    &'a [brokk_bifrost_analysis::analyzer::Language],
    &'a brokk_bifrost_rql_api::query::QueryPathScope,
)> {
    use brokk_bifrost_rql_api::query::SetOperator;

    let mut leaves = Vec::new();
    let mut pending = vec![plan];
    while let Some(current) = pending.pop() {
        // Row placement uses the partitioning proof; the withheld-row proof
        // is narrower (it rejects EnclosingDecl), but its Rust BindingUses
        // macro exception is also needed here. Non-local captured seeds cannot
        // certify the location of their output anchor.
        if fallback_output
            && (current
                .steps
                .iter()
                .any(|step| step.op().rows_may_leave_seed_file())
                || (current.steps.contains(&QueryStep::BindingUses)
                    && !brokk_bifrost_rql_api::structural::search::plan_steps_preserve_file(
                        current,
                    ))
                || matches!(&current.source, CodeQueryPlanSource::Seed(seed)
                    if !seed.positive_capture_names().is_empty()
                        && !brokk_bifrost_rql_api::structural::search::seed_is_value_local(seed)))
        {
            *unknown = true;
        }
        match &current.source {
            CodeQueryPlanSource::Seed(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::Occurrences(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::Scopes(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::Bindings(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::Paths(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::GenerationSites(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::Exports(seed) => {
                leaves.push((seed.languages.as_slice(), &seed.where_globs));
            }
            CodeQueryPlanSource::Set { op, branches } => {
                if fallback_output && matches!(op, SetOperator::Except | SetOperator::Intersect) {
                    pending.extend(branches.first());
                } else {
                    pending.extend(branches);
                }
            }
            CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::DependencyEvidence(_) => {}
            _ => *unknown = true,
        }
    }
    leaves
}

fn query_plan_source_supports_execution_scope(source: &CodeQueryPlanSource) -> bool {
    let mut pending = vec![source];
    while let Some(source) = pending.pop() {
        match source {
            // Configuration seeds and dependency evidence ignore a narrowed
            // unit scope, and a cross-domain operator reads both of its inputs
            // whole (#3284).
            CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_)
            | CodeQueryPlanSource::CallReachability(_)
            | CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_) => return false,
            CodeQueryPlanSource::Join(_) => return false,
            CodeQueryPlanSource::Set { branches, .. } => {
                pending.extend(branches.iter().map(|branch| &branch.source));
            }
            CodeQueryPlanSource::Seed(_)
            | CodeQueryPlanSource::Occurrences(_)
            | CodeQueryPlanSource::Scopes(_)
            | CodeQueryPlanSource::Bindings(_)
            | CodeQueryPlanSource::Paths(_)
            | CodeQueryPlanSource::GenerationSites(_)
            | CodeQueryPlanSource::Exports(_) => {}
        }
    }
    true
}

impl DefaultPolicyEvaluator<'_> {
    /// One typestate policy's evaluation, from its compile through its
    /// projection batch.
    ///
    /// Lifted out of the `match` arm so that every path it can take -- a
    /// missing specification, an incomplete compile, a refused authority, an
    /// absent adapter -- returns to one place that records what this policy's
    /// unit attempt did.
    fn evaluate_typestate_policy(
        &self,
        policy: &LoadedPolicy,
        context: &PolicyEvaluationContext<'_>,
        subject_scope: CodeQueryExecutionScope<'_>,
        budget: &mut PolicyBudget,
        host_budget: PolicyBudget,
    ) -> Result<PolicyRun, PolicyRunError> {
        let Some(spec) = policy.resolved_typestate() else {
            return failed_policy_run(
                policy,
                PolicyAnalysisType::Typestate,
                "loaded typestate policy is missing its resolved analysis specification",
                &host_budget,
            );
        };
        match self.typestate {
            Some(adapter) => {
                let compilation = match adapter.compilation_hashes(
                    policy,
                    spec,
                    context,
                    subject_scope,
                    &host_budget,
                ) {
                    Ok(compilation) => compilation,
                    Err(TypestateCompilationFailure::Incomplete {
                        reasons,
                        diagnostic,
                        incompleteness,
                        message,
                        work,
                    }) => {
                        *budget = host_budget;
                        if diagnostic.is_some() {
                            // The evaluation ledger gates both unit and whole-report reuse.
                            brokk_bifrost_analysis::analyzer::join_evaluation_verdict(
                                brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                                    brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal,
                                ),
                            );
                        }
                        return inconclusive_policy_run_many(
                            policy,
                            PolicyAnalysisType::Typestate,
                            IncompleteRunCause {
                                reasons: reasons.into_vec(),
                                diagnostic_code: diagnostic,
                                incompleteness,
                            },
                            &message,
                            *work,
                            &host_budget,
                            Default::default(),
                        );
                    }
                    Err(TypestateCompilationFailure::Failed {
                        reason,
                        message,
                        work,
                    }) => {
                        *budget = host_budget;
                        return failed_policy_run_with_reason(
                            policy,
                            PolicyAnalysisType::Typestate,
                            Vec::new(),
                            reason,
                            &message,
                            *work,
                            &host_budget,
                            context.acceptance_hint,
                        );
                    }
                };
                let authority = match TypestateProjectionAuthority::from_loaded_compilation(
                    policy,
                    compilation.protocol_hash(),
                    compilation.binding_plan_hash(),
                ) {
                    Ok(authority) => authority,
                    Err(_) => {
                        *budget = host_budget;
                        return failed_policy_run(
                            policy,
                            PolicyAnalysisType::Typestate,
                            "typestate projection authority could not be derived from the loaded policy",
                            &host_budget,
                        );
                    }
                };
                let payload =
                    adapter.evaluate_typestate(&authority, policy, spec, context, &host_budget);
                let batch = authority.seal_batch(payload);
                assemble_typestate_projection_batch(
                    policy,
                    &authority,
                    batch,
                    context,
                    &host_budget,
                )
            }
            None => unsupported_policy_run(
                policy,
                PolicyAnalysisType::Typestate,
                PolicyCapability::TypestateEvaluation,
                "typestate policy evaluation requires an installed typestate adapter",
                &host_budget,
            ),
        }
    }
}

/// Whether this analysis records its own reuse review.
///
/// A family that is partitioned into evaluation units reports what its attempt
/// did with them, including the reason it widened when it did; every other
/// family is evaluated exactly as a run with no units evaluates it, and the
/// caller says so once. A relational assertion is not sliced: its plan is
/// evaluated over whole row vectors whose contributor indices are positional.
const fn evaluates_by_unit(analysis: &PolicyAnalysis) -> bool {
    match analysis {
        // An assertion policy is sliced either way: a plain one by its subject
        // selector and its per-file asserts, a relational one by its bindings.
        PolicyAnalysis::Match { .. }
        | PolicyAnalysis::Assertion { .. }
        // A typestate policy is sliced by its solver roots: one unit per root
        // procedure, whose product is what one iteration of the per-root loop
        // appends.
        | PolicyAnalysis::Typestate { .. } => true,
        PolicyAnalysis::Taint { .. } | PolicyAnalysis::Flow { .. } => false,
    }
}

fn evaluate_match_policy(
    policy: &LoadedPolicy,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    subject_batch: Option<&SubjectQueryBatch<'_>>,
    execution_scope: Option<CodeQueryExecutionScope<'_>>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Result<PolicyRun, PolicyRunError> {
    // An evaluation that holds an incremental context has units to reuse and a
    // workspace to verify them against; one that does not executes exactly as
    // it always has. The two paths meet again at `assemble_match_run`, over
    // the same rendered rows.
    let evaluated = match execution_scope {
        Some(execution_scope) => match match_policy_query(policy) {
            Ok(query) => {
                let verifier = subject_anchor_verifier(policy, anchor_hosts);
                let mut evaluated = evaluate_match_query_candidates_in_scope(
                    &policy.definition().metadata.id,
                    policy.definition().completion_on_depth_bound_reached,
                    policy_flow_resources(policy, context.flow_resources(), budget),
                    context.analyzer,
                    context.workspace,
                    query,
                    budget,
                    context.cancellation,
                    observe_primary_scope(
                        execution_scope
                            .with_barrier_out_at_sinks(policy.definition().barrier_out_at_sinks()),
                        verifier.as_ref(),
                    ),
                );
                append_match_guard_load_notes(policy, &mut evaluated);
                evaluated
            }
            Err(refusal) => refusal.into_run(budget),
        },
        None => match context.incremental {
            Some(incremental) => evaluate_match_policy_by_unit(
                policy,
                incremental,
                context,
                budget,
                subject_batch,
                anchor_hosts,
            ),
            None => match subject_batch {
                Some(batch) => shared_match_candidates(policy, batch, context, budget),
                None => evaluate_match_policy_candidates_with_hosts(
                    policy,
                    context.flow_resources(),
                    context.analyzer,
                    context.workspace,
                    budget,
                    context.cancellation,
                    anchor_hosts,
                ),
            },
        },
    };
    assemble_match_run(
        policy,
        evaluated,
        context.cvss_overlays,
        context.organizational_risk,
        budget,
        context.acceptance_hint,
    )
}

fn apply_declared_subset_to_run(
    reason: &str,
    completion: &mut PolicyRunCompletion,
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    budget: &PolicyBudget,
) {
    let code = CodeQueryDiagnosticCode::PolicyDeclaredProvenSubset;
    match completion {
        PolicyRunCompletion::Complete => {
            *completion = PolicyRunCompletion::proven_subset(vec![code])
                .expect("one declared non-exhaustive code");
        }
        PolicyRunCompletion::ProvenSubset { codes } => {
            codes.push(code);
            codes.sort();
            codes.dedup();
        }
        _ => {}
    }
    if !matches!(
        completion,
        PolicyRunCompletion::ProvenSubset { .. } | PolicyRunCompletion::Inconclusive { .. }
    ) {
        return;
    }
    let diagnostic = PolicyDiagnostic::try_new(
        PolicyDiagnosticCode::CodeQuery {
            code: code
                .try_into()
                .expect("coverage diagnostic is not typestate partial"),
        },
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::DeclaredNonExhaustive,
        reason,
        None,
        Vec::new(),
        crate::RelatedLocationOmissions::Known(0),
    )
    .expect("authored coverage reason is validated at load time")
    .with_execution_cause(None);
    diagnostics.record_diagnostic(&diagnostic);
    if budget.max_diagnostics() > 0 {
        if diagnostics.len() == budget.max_diagnostics() {
            diagnostics.pop();
            *diagnostics_truncated = true;
        }
        diagnostics.push(diagnostic);
    } else {
        diagnostics.record_omitted_severity(diagnostic.severity());
        *diagnostics_truncated = true;
    }
    if *diagnostics_truncated {
        completion.reflect_truncated_diagnostics(diagnostics);
    }
}

fn assemble_match_run(
    policy: &LoadedPolicy,
    mut evaluated: EvaluatedMatchPolicy,
    cvss_overlays: &[CvssEvaluationOverlay],
    organizational_risk: &[OrganizationalRiskOverlay],
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    let metadata = &policy.definition().metadata;
    if let Some(reason) = metadata.proven_subset_reason.as_deref() {
        for candidate in &mut evaluated.candidates {
            candidate.completeness = finding_completeness_with_declared_non_exhaustiveness(
                std::mem::replace(&mut candidate.completeness, FindingCompleteness::Complete),
            );
        }
        apply_declared_subset_to_run(
            reason,
            &mut evaluated.completion,
            &mut evaluated.diagnostics,
            &mut evaluated.diagnostics_truncated,
            budget,
        );
    }
    let message = match &metadata.message {
        PolicyMessageSpec::Static { text } => text.clone(),
        PolicyMessageSpec::Generated { .. } => {
            return preserving_diagnostic_summary(
                failed_policy_run(
                    policy,
                    PolicyAnalysisType::Match,
                    "match policy presentation could not be projected into a finding",
                    budget,
                ),
                &evaluated.diagnostics.omitted_summary(),
            );
        }
    };
    let classification = match reduce_finding_classification(
        policy.definition().classification.as_ref(),
        ClassificationProjection::match_finding(),
        None,
    ) {
        Ok(classification) => classification,
        Err(_) => {
            return preserving_diagnostic_summary(
                failed_policy_run(
                    policy,
                    PolicyAnalysisType::Match,
                    "match policy classification could not be reduced",
                    budget,
                ),
                &evaluated.diagnostics.omitted_summary(),
            );
        }
    };
    let mut findings = Vec::with_capacity(evaluated.candidates.len());
    for mut candidate in evaluated.candidates {
        let expected_id = candidate.id;
        let mut retained_evidence_refs = candidate.proof.evidence_refs().to_vec();
        retained_evidence_refs.sort();
        retained_evidence_refs.dedup();
        let organizational_risk = match reduce_organizational_risk(
            organizational_risk,
            &metadata.id,
            &expected_id,
            &[],
            budget,
        ) {
            OrganizationalRiskReduction::Selected(assessment) => assessment,
            OrganizationalRiskReduction::BudgetExceeded => {
                record_run_incomplete(
                    &mut evaluated.completion,
                    &mut evaluated.diagnostics,
                    &mut evaluated.diagnostics_truncated,
                    PolicyIncompleteReason::OrganizationalRiskOverlayBudget,
                    "organizational-risk overlays exceed the host evaluation budget",
                    budget,
                );
                None
            }
            OrganizationalRiskReduction::Conflict => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_reason(
                        policy,
                        PolicyAnalysisType::Match,
                        findings,
                        PolicyFailureReason::ConflictingOrganizationalRiskOverlay,
                        "applicable organizational-risk overlays have conflicting maximal assessments",
                        evaluated.work,
                        budget,
                        hint,
                    ),
                    &evaluated.diagnostics.omitted_summary(),
                );
            }
        };
        let (organizational_risk, organizational_risk_omitted_evidence_refs) =
            retain_organizational_risk_evidence(
                organizational_risk,
                &mut retained_evidence_refs,
                budget,
            );
        let Some(available_for_evidence) = available_for_core_evidence(
            &classification,
            &candidate.proof,
            organizational_risk.as_ref(),
            budget,
        ) else {
            omit_finding_for_report_budget(
                &mut evaluated.completion,
                &mut evaluated.diagnostics,
                &mut evaluated.diagnostics_truncated,
                &mut evaluated.work,
                "valid match evidence exceeded the host report-retention budget",
                budget,
            );
            continue;
        };
        let Some(cvss_retained_bytes) =
            available_for_evidence.checked_sub(candidate.evidence.retained_size())
        else {
            omit_finding_for_report_budget(
                &mut evaluated.completion,
                &mut evaluated.diagnostics,
                &mut evaluated.diagnostics_truncated,
                &mut evaluated.work,
                "valid match evidence exceeded the host report-retention budget",
                budget,
            );
            continue;
        };
        let (cvss, cvss_omitted_evidence_refs) = match reduce_cvss_for_finding(
            policy,
            CvssFindingProjection::Match {
                anchor: candidate.evidence.anchor(),
            },
            cvss_overlays,
            &retained_evidence_refs,
            &[],
            cvss_retained_bytes,
            budget,
        ) {
            Ok(outcome) => {
                if let Some(reason) = outcome.incomplete_reason {
                    record_run_incomplete(
                        &mut evaluated.completion,
                        &mut evaluated.diagnostics,
                        &mut evaluated.diagnostics_truncated,
                        reason,
                        "CVSS reduction exceeded its bounded evaluation budget",
                        budget,
                    );
                }
                debug_assert_eq!(
                    outcome.evidence_refs_truncated,
                    outcome.omitted_evidence_refs_lower_bound > 0
                );
                (outcome.assessment, outcome.omitted_evidence_refs)
            }
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        PolicyAnalysisType::Match,
                        findings,
                        "CVSS reduction rejected a validated match projection",
                        evaluated.work,
                        budget,
                        hint,
                    ),
                    &evaluated.diagnostics.omitted_summary(),
                );
            }
        };
        let omitted_evidence_refs_lower_bound = combined_evidence_omission_lower_bound(
            0,
            &organizational_risk_omitted_evidence_refs,
            &cvss_omitted_evidence_refs,
        );
        let mut paths = match project_call_paths(
            candidate.call_path_evidence.as_ref(),
            &candidate.location,
            budget,
        ) {
            Ok(paths) => paths,
            Err(()) => {
                return failed_policy_run_with_findings(
                    policy,
                    PolicyAnalysisType::Match,
                    findings,
                    "certified call-path evidence could not be retained",
                    evaluated.work,
                    budget,
                    hint,
                );
            }
        };
        candidate.related.append(&mut paths.related);
        candidate.related.sort();
        candidate.related.dedup();
        let local_related_omissions = u64::try_from(
            candidate
                .related
                .len()
                .saturating_sub(budget.max_related_locations_per_finding()),
        )
        .expect("related location counts fit u64");
        if local_related_omissions > 0 {
            evaluated
                .work
                .record_budget_refusal("policy/related_locations_per_finding");
        }
        let related_omissions = candidate.related_omissions.combined(
            brokk_bifrost_core::omission::OmissionCount::exact(local_related_omissions),
        );
        let omitted_related_locations_lower_bound = related_omissions.count();
        candidate
            .related
            .truncate(budget.max_related_locations_per_finding());
        if omitted_related_locations_lower_bound > 0 {
            if !candidate.related_omissions.is_empty() {
                // #12105: pointer source-range retention can omit evidence
                // before policy adaptation, with no query diagnostic. Keep
                // that operational origin instead of deriving Content from
                // the broad PartialDiscovery completion reason.
                evaluated.diagnostics.record_typed_cause(
                    &PolicyDiagnosticCode::EvaluationFailure,
                    PolicyDiagnosticImpact::RunIncomplete,
                    crate::finding::PolicyDiagnosticExecutionCause::Known(Some(
                        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
                    )),

                );
            }
            record_run_incomplete(
                &mut evaluated.completion,
                &mut evaluated.diagnostics,
                &mut evaluated.diagnostics_truncated,
                if local_related_omissions > 0 {
                    PolicyIncompleteReason::ReportRetentionBudget
                } else {
                    PolicyIncompleteReason::PartialDiscovery
                },
                "related source evidence is incomplete after bounded projection",
                budget,
            );
        }
        let completeness = finding_completeness_with_omission(
            candidate.completeness,
            omitted_related_locations_lower_bound,
            FindingIncompleteReason::RelatedLocationsTruncated,
        );
        let severity = finding_severity(&metadata.severity, cvss.as_ref());
        let completeness = finding_completeness_with_omission(
            completeness,
            u64::from(
                paths.witnesses_omitted > 0
                    || paths.witnesses.iter().any(|witness| witness.truncated()),
            ),
            FindingIncompleteReason::WitnessTruncated,
        );
        let retained_related_count = candidate.related.len() as u64;
        let finding = PolicyFinding::try_new_shedding_detail(
            metadata.id.clone(),
            policy.semantic_hash(),
            severity,
            message.clone(),
            classification.clone(),
            candidate.certainty,
            finding_completeness_with_omission(
                completeness,
                omitted_evidence_refs_lower_bound,
                FindingIncompleteReason::EvidenceTruncated,
            ),
            candidate.location,
            candidate.related,
            omitted_related_locations_lower_bound > 0,
            omitted_related_locations_lower_bound,
            PolicyFindingEvidence::Match {
                evidence: candidate.evidence,
            },
            omitted_evidence_refs_lower_bound > 0,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            candidate.proof,
            paths.witnesses,
            paths.witnesses_omitted > 0,
            paths.witnesses_omitted,
            budget,
        )
        .map(|(finding, detail_omitted)| {
            let omitted = related_omissions.combined(
                brokk_bifrost_core::omission::OmissionCount::exact(if detail_omitted {
                    retained_related_count
                } else {
                    0
                }),
            );
            (
                finding.with_related_locations_omitted(omitted),
                detail_omitted,
            )
        });
        match finding {
            Ok((finding, detail_omitted)) if finding.id() == expected_id => {
                if detail_omitted {
                    record_detail_retention(
                        &mut evaluated.completion,
                        &mut evaluated.diagnostics,
                        &mut evaluated.work,
                    );
                }
                findings.push(finding);
            }
            Err(error) if error.is_budget_limit_exceeded() => {
                omit_finding_for_report_budget(
                    &mut evaluated.completion,
                    &mut evaluated.diagnostics,
                    &mut evaluated.diagnostics_truncated,
                    &mut evaluated.work,
                    "a valid match finding exceeded the host report-retention budget",
                    budget,
                );
            }
            Ok(_) | Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        PolicyAnalysisType::Match,
                        findings,
                        "a validated match candidate could not be retained as a policy finding",
                        evaluated.work,
                        budget,
                        hint,
                    ),
                    &evaluated.diagnostics.omitted_summary(),
                );
            }
        }
    }
    finish_assembled_run(
        policy,
        PolicyAnalysisType::Match,
        evaluated.completion,
        findings,
        evaluated.diagnostics,
        evaluated.diagnostics_truncated,
        evaluated.work,
        "match evaluation produced an invalid policy run",
        budget,
        hint,
    )
}
/// The report severity a finding of this policy carries.
///
/// `cvss` is the finding's own assessment set. Passing `None` therefore asks
/// the same question about the policy itself: the severity a finding would
/// carry before any CVSS evidence exists, which is what a run-level gate such
/// as `(on-unknown :verdict fail-closed)` has to compare against.
pub(crate) fn finding_severity(
    spec: &PolicySeveritySpec,
    cvss: Option<&super::cvss::CvssAssessmentSet>,
) -> FindingSeverity {
    match spec {
        PolicySeveritySpec::Fixed { level } => match level {
            PolicyLevel::Note => FindingSeverity::Note,
            PolicyLevel::Warning => FindingSeverity::Warning,
            PolicyLevel::Error => FindingSeverity::Error,
        },
        PolicySeveritySpec::Unrated => FindingSeverity::Unrated,
        PolicySeveritySpec::Cvss { when_unscored } => cvss
            .and_then(super::cvss::CvssAssessmentSet::selected_severity)
            .map_or(*when_unscored, |severity| match severity {
                CvssSeverity::None | CvssSeverity::Low => FindingSeverity::Note,
                CvssSeverity::Medium => FindingSeverity::Warning,
                CvssSeverity::High | CvssSeverity::Critical => FindingSeverity::Error,
            }),
    }
}

fn finding_completeness_with_omission(
    completeness: FindingCompleteness,
    omitted_lower_bound: u64,
    reason: FindingIncompleteReason,
) -> FindingCompleteness {
    if omitted_lower_bound == 0 {
        return completeness;
    }
    let mut reasons = completeness.reasons().to_vec();
    reasons.push(reason);
    FindingCompleteness::partial(reasons).expect("one typed finding-incomplete reason is canonical")
}

fn finding_completeness_with_declared_non_exhaustiveness(
    completeness: FindingCompleteness,
) -> FindingCompleteness {
    let mut reasons = completeness.reasons().to_vec();
    reasons.push(FindingIncompleteReason::DeclaredNonExhaustive);
    FindingCompleteness::partial(reasons)
        .expect("declared non-exhaustiveness is a bounded typed finding reason")
}

fn combined_evidence_omission_lower_bound(
    prior_unknown_lower_bound: u64,
    organizational_risk_omissions: &[EvidenceRef],
    cvss_omissions: &[EvidenceRef],
) -> u64 {
    let mut known = organizational_risk_omissions.to_vec();
    known.extend_from_slice(cvss_omissions);
    known.sort();
    known.dedup();
    prior_unknown_lower_bound.max(u64::try_from(known.len()).unwrap_or(u64::MAX))
}

fn available_for_core_evidence(
    classification: &super::classification::FindingClassification,
    proof: &ProofMetadata,
    organizational_risk: Option<&OrganizationalRiskAssessment>,
    budget: &PolicyBudget,
) -> Option<usize> {
    let non_core = classification
        .retained_size()
        .saturating_add(proof.retained_size())
        .saturating_add(organizational_risk.map_or(0, OrganizationalRiskAssessment::retained_size));
    budget
        .max_evidence_bytes_per_finding()
        .checked_sub(non_core)
}

fn largest_fitting_future_evidence_prefix<T: RetainedSize>(
    total_items: usize,
    max_items: usize,
    available_bytes: usize,
    mut build: impl FnMut(usize, bool, u64) -> Result<T, FutureEvidenceError>,
) -> Result<Option<(T, u64)>, FutureEvidenceError> {
    let mut lower = 0_usize;
    let mut upper = total_items.min(max_items).saturating_add(1);
    let mut best = None;
    while lower < upper {
        let retained = lower + (upper - lower) / 2;
        let omitted = total_items.saturating_sub(retained);
        match build(
            retained,
            omitted > 0,
            u64::try_from(omitted).unwrap_or(u64::MAX),
        ) {
            Ok(evidence) if evidence.retained_size() <= available_bytes => {
                best = Some((evidence, u64::try_from(omitted).unwrap_or(u64::MAX)));
                lower = retained.saturating_add(1);
            }
            Ok(_) | Err(FutureEvidenceError::RetainedEvidenceBudget { .. }) => {
                upper = retained;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(best)
}

enum OrganizationalRiskReduction {
    Selected(Option<OrganizationalRiskAssessment>),
    BudgetExceeded,
    Conflict,
}

fn reduce_organizational_risk(
    overlays: &[OrganizationalRiskOverlay],
    policy_id: &PolicyId,
    finding_id: &PolicyFindingId,
    source_scenarios: &[SourceScenarioId],
    budget: &PolicyBudget,
) -> OrganizationalRiskReduction {
    if overlays.len() > budget.max_organizational_risk_overlays() {
        return OrganizationalRiskReduction::BudgetExceeded;
    }
    let applicable = overlays
        .iter()
        .filter(|overlay| {
            overlay
                .scope
                .applies_to(policy_id, finding_id, source_scenarios)
        })
        .collect::<Vec<_>>();
    let maximal = applicable
        .iter()
        .copied()
        .filter(|candidate| {
            !applicable
                .iter()
                .any(|other| other.scope.strictly_refines(&candidate.scope))
        })
        .collect::<Vec<_>>();
    let Some(first) = maximal.first() else {
        return OrganizationalRiskReduction::Selected(None);
    };
    if maximal
        .iter()
        .skip(1)
        .any(|overlay| overlay.assessment != first.assessment)
    {
        return OrganizationalRiskReduction::Conflict;
    }
    OrganizationalRiskReduction::Selected(Some(first.assessment.clone()))
}

fn retain_organizational_risk_evidence(
    mut assessment: Option<OrganizationalRiskAssessment>,
    retained_refs: &mut Vec<EvidenceRef>,
    budget: &PolicyBudget,
) -> (Option<OrganizationalRiskAssessment>, Vec<EvidenceRef>) {
    let Some(value) = &mut assessment else {
        return (None, Vec::new());
    };
    let mut allowed = Vec::with_capacity(value.evidence_refs().len());
    let mut omitted = Vec::new();
    for reference in value.evidence_refs() {
        match retained_refs.binary_search(reference) {
            Ok(_) => allowed.push(reference.clone()),
            Err(index) if retained_refs.len() < budget.max_evidence_refs_per_finding() => {
                retained_refs.insert(index, reference.clone());
                allowed.push(reference.clone());
            }
            Err(_) => omitted.push(reference.clone()),
        }
    }
    allowed.sort();
    allowed.dedup();
    omitted.sort();
    omitted.dedup();
    value.retain_evidence_refs(&allowed);
    (assessment, omitted)
}

fn projected_core_evidence_refs(
    report: &super::projection::ProjectedFindingReport,
    origins: &[super::future_evidence::TaintOriginEvidence],
) -> Vec<EvidenceRef> {
    let mut refs = Vec::new();
    for origin in origins {
        refs.extend(origin.evidence_refs().iter().cloned());
    }
    refs.extend(report.proof.evidence_refs().iter().cloned());
    for related in &report.related {
        refs.extend(related.evidence_refs().iter().cloned());
    }
    for witness in &report.witnesses {
        for step in witness.steps() {
            refs.extend(step.evidence_refs().iter().cloned());
        }
    }
    refs.sort();
    refs.dedup();
    refs
}

/// Summarize incomplete row coverage without inventing an execution failure.
/// The inventory keeps every upstream cause, even when no detail fits. The
/// retained representative uses one of those same causes in canonical order.
fn retain_incomplete_summary_diagnostic(
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    max_diagnostics: usize,
    upstream: &crate::finding::PolicyDiagnosticCauses,
    reasons: &[PolicyIncompleteReason],
    diagnostic: PolicyDiagnostic,
) {
    use crate::finding::PolicyDiagnosticExecutionCause;
    use brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause;

    let mut causes = upstream
        .iter()
        .filter(|cause| {
            cause.impact() != PolicyDiagnosticImpact::Advisory
                && cause.code() != "report_retention_budget"
        })
        .map(|cause| cause.execution_cause())
        .collect::<Vec<_>>();
    // Coverage can become incomplete without a query diagnostic: cancellation,
    // truncated input rows, and the relational evaluator's own work limits.
    // Semantic coverage reasons cannot erase an operational upstream cause.
    let reason_causes = reasons
        .iter()
        .filter_map(|reason| {
            use PolicyIncompleteReason::*;
            let cause = match reason {
                Cancelled | DeadlineExceeded | RuleDeadlineExceeded => {
                    Some(DiagnosticExecutionCause::Cancelled)
                }
                BatchFindingLimit
                | ScannedFileBudget
                | SourceByteBudget
                | FactNodeBudget
                | PipelineRowBudget
                | ExecutionMemoryBudget
                | ImportGraphBudget
                | ReferenceCandidateBudget
                | DepthBoundReached
                | CvssVariantBudget
                | ProjectionScenarioMembershipBudget
                | OrganizationalRiskOverlayBudget => Some(DiagnosticExecutionCause::Budget),
                // Retention has its own summary. It does not make the evaluated row
                // set operationally incomplete; leave its typing to that producer.
                ReportRetentionBudget => return None,
                // A configured result grant is ConfiguredCap, whose existing
                // producer contract has no execution cause. Real work-budget
                // origins remain in the upstream inventory.
                QueryResultLimit
                | UsesCandidateUnavailable
                | UsesCandidateIncomplete
                | UsesCandidateUnresolved
                | UsesInverseUnconfirmed
                | UsesSourceUnavailable
                | UsesProjectionMissing
                | NoAnalyzableFiles
                | PartialDiscovery
                | CapabilityIncomplete
                | EndpointDominanceUndecidable
                | StableAnchorUnavailable
                | WithoutFlowUnknown
                | StaleWorkspaceMembership
                | DeclaredInconclusive
                | MayProofIncomplete => None,
            };
            Some((*reason, PolicyDiagnosticExecutionCause::Known(cause)))
        })
        .collect::<Vec<_>>();
    causes.extend(reason_causes.iter().map(|(_, cause)| *cause));
    if causes.is_empty() {
        causes.push(PolicyDiagnosticExecutionCause::Known(None));
    }
    causes.sort();
    causes.dedup();
    let mut representative = None;
    for cause in causes {
        let diagnostic = diagnostic.clone().with_policy_execution_cause(cause);
        let mut has_reason = false;
        for &(reason, mapped) in &reason_causes {
            if mapped == cause {
                diagnostics.record_reason_cause(diagnostic.code(), cause, reason);
                has_reason = true;
            }
        }
        if !has_reason
            && !upstream.iter().any(|item| {
                item.impact() != PolicyDiagnosticImpact::Advisory
                    && item.code() != "report_retention_budget"
                    && item.execution_cause() == cause
            })
        {
            diagnostics.record_typed_cause(diagnostic.code(), diagnostic.impact(), cause);
        }
        representative = Some(diagnostic);
    }
    // The summary's bits are now recorded under its actual code; attach the
    // upstream origins to those same entries.
    diagnostics.carry_upstream_origins(upstream, diagnostic.code());
    if diagnostics.len() >= max_diagnostics {
        diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Warning);
        *diagnostics_truncated = true;
        return;
    }
    diagnostics.push_recorded(representative.expect("an incomplete run has at least one cause"));
}

fn record_run_incomplete(
    completion: &mut PolicyRunCompletion,
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    reason: PolicyIncompleteReason,
    message: &str,
    budget: &PolicyBudget,
) {
    if !completion.mark_inconclusive(reason) {
        return;
    }
    let code = match reason {
        PolicyIncompleteReason::ReportRetentionBudget => {
            PolicyDiagnosticCode::ReportRetentionBudget
        }
        PolicyIncompleteReason::CvssVariantBudget => PolicyDiagnosticCode::CvssVariantBudget,
        PolicyIncompleteReason::OrganizationalRiskOverlayBudget => {
            PolicyDiagnosticCode::OrganizationalRiskOverlayBudget
        }
        _ => PolicyDiagnosticCode::EvaluationFailure,
    };
    if reason != PolicyIncompleteReason::ReportRetentionBudget {
        let upstream = diagnostics.causes().clone();
        retain_incomplete_summary_diagnostic(
            diagnostics,
            diagnostics_truncated,
            budget.max_diagnostics(),
            &upstream,
            &[reason],
            PolicyDiagnostic::new_bounded(
                code,
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                message,
            ),
        );
        return;
    }
    diagnostics.record_cause(&code, PolicyDiagnosticImpact::RunIncomplete);
    *diagnostics_truncated |= insert_policy_diagnostic_bounded(
        diagnostics,
        incomplete_run_diagnostic(code, message),
        budget.max_diagnostics(),
    );
}

/// A run-incomplete explanation is the only account of why the run is
/// inconclusive, so an over-long one is shortened, never dropped (#15532).
pub(super) fn incomplete_run_diagnostic(
    code: PolicyDiagnosticCode,
    message: &str,
) -> PolicyDiagnostic {
    PolicyDiagnostic::new_bounded(
        code,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunIncomplete,
        message,
    )
}

fn record_detail_retention(
    completion: &mut PolicyRunCompletion,
    diagnostics: &mut PolicyDiagnostics,
    work: &mut PolicyWorkReport,
) {
    completion.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
    diagnostics.record_typed_cause(
        &PolicyDiagnosticCode::ReportRetentionBudget,
        PolicyDiagnosticImpact::RunIncomplete,
        crate::finding::PolicyDiagnosticExecutionCause::DetailRetention,
    );
    work.record_budget_refusal("policy/retained_report_bytes");
}

fn omit_finding_for_report_budget(
    completion: &mut PolicyRunCompletion,
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    work: &mut PolicyWorkReport,
    message: &str,
    budget: &PolicyBudget,
) {
    work.add_retention_omitted_findings(1);
    record_run_incomplete(
        completion,
        diagnostics,
        diagnostics_truncated,
        PolicyIncompleteReason::ReportRetentionBudget,
        message,
        budget,
    );
}

fn unsupported_policy_run(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    capability: PolicyCapability,
    message: &str,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    let diagnostic = PolicyDiagnostic::new_bounded(
        PolicyDiagnosticCode::UnsupportedAnalysis,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunUnsupported,
        message,
    )
    .with_execution_cause(None);
    let retain_diagnostic = budget.max_diagnostics() > 0;
    let mut diagnostics: PolicyDiagnostics = std::iter::once(diagnostic).collect();
    diagnostics.record_typed_cause(
        &PolicyDiagnosticCode::UnsupportedAnalysis,
        PolicyDiagnosticImpact::RunUnsupported,
        crate::finding::PolicyDiagnosticExecutionCause::Known(None),
    );
    if !retain_diagnostic {
        diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Warning);
        diagnostics.clear();
    }
    PolicyRun::try_new(
        policy.definition().metadata.certainty_reason.as_deref(),
        policy.definition().metadata.id.clone(),
        policy.semantic_hash(),
        analysis_type,
        PolicyRunCompletion::Unsupported { capability },
        Vec::new(),
        diagnostics,
        !retain_diagnostic,
        work_report(CodeQueryExecutionWork::default(), 0, 0),
        budget,
    )
}

fn unsupported_scoped_policy_run(
    policy: &LoadedPolicy,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    unsupported_policy_run(
        policy,
        policy.definition().analysis.analysis_type(),
        PolicyCapability::QueryDomain {
            domain: "execution_scope".to_owned(),
            capability: Some("seed_scope".to_owned()),
            reason: "query_source_not_scope_aware".to_owned(),
        },
        "explicit execution scope is supported only for Match and Assertion seed queries whose sources honor scope; this policy has an unsupported source or analysis family",
        budget,
    )
}

fn failed_policy_run(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    message: &str,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    failed_policy_run_with_findings(
        policy,
        analysis_type,
        Vec::new(),
        message,
        work_report(CodeQueryExecutionWork::default(), 0, 0),
        budget,
        None,
    )
}

struct IncompleteRunCause {
    reasons: Vec<PolicyIncompleteReason>,
    diagnostic_code: Option<CodeQueryDiagnosticCode>,
    /// The selector's structured cause; types the run diagnostic's execution
    /// cause when no diagnostic code names one.
    incompleteness: Option<brokk_bifrost_rql_api::structural::results::Incompleteness>,
}

fn inconclusive_policy_run_many(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    cause: IncompleteRunCause,
    message: &str,
    work: PolicyWorkReport,
    budget: &PolicyBudget,
    gap_sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        CodeQueryDiagnosticCode,
    >,
) -> Result<PolicyRun, PolicyRunError> {
    let IncompleteRunCause {
        reasons,
        diagnostic_code,
        incompleteness,
    } = cause;
    // A plan capacity stop is execution-dependent, like the other typestate
    // budget gaps; it must never be retained as a content answer.
    let code = match diagnostic_code {
        Some(code) => PolicyDiagnosticCode::CodeQuery {
            code: code
                .try_into()
                .expect("compilation diagnostic is registered"),
        },
        None => PolicyDiagnosticCode::EvaluationFailure,
    };
    let diagnostic = incomplete_run_diagnostic(code.clone(), message);
    let diagnostic = match diagnostic_code {
        Some(code) => diagnostic.with_execution_cause(code.inherent_execution_cause()),
        None => match incompleteness {
            Some(incompleteness) => {
                diagnostic.with_execution_cause(incompleteness.execution_cause())
            }
            None => diagnostic,
        },
    };
    let retain_diagnostic = budget.max_diagnostics() > 0;
    let mut diagnostics: PolicyDiagnostics = std::iter::once(diagnostic).collect();
    if let Some(diagnostic_code) = diagnostic_code {
        diagnostics.record_reason_cause(
            &code,
            crate::finding::PolicyDiagnosticExecutionCause::Known(
                diagnostic_code.inherent_execution_cause(),
            ),
            PolicyIncompleteReason::PartialDiscovery,
        );
    } else if let Some(incompleteness) = incompleteness {
        diagnostics.record_typed_cause(
            &code,
            PolicyDiagnosticImpact::RunIncomplete,
            crate::finding::PolicyDiagnosticExecutionCause::Known(incompleteness.execution_cause()),
        );
    } else {
        diagnostics.record_cause(&code, PolicyDiagnosticImpact::RunIncomplete);
    }
    if !retain_diagnostic {
        diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Warning);
        diagnostics.clear();
    }
    PolicyRun::try_new(
        policy.definition().metadata.certainty_reason.as_deref(),
        policy.definition().metadata.id.clone(),
        policy.semantic_hash(),
        analysis_type,
        completion_with_query_sites(reasons, InconclusiveScope::Run, gap_sites),
        Vec::new(),
        diagnostics,
        !retain_diagnostic,
        work,
        budget,
    )
}

fn failed_policy_run_with_findings(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    findings: Vec<PolicyFinding>,
    message: &str,
    work: PolicyWorkReport,
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    failed_policy_run_with_reason(
        policy,
        analysis_type,
        findings,
        PolicyFailureReason::InternalInvariant,
        message,
        work,
        budget,
        hint,
    )
}

#[allow(clippy::too_many_arguments)]
fn failed_policy_run_with_reason(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    mut findings: Vec<PolicyFinding>,
    reason: PolicyFailureReason,
    message: &str,
    work: PolicyWorkReport,
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    findings.retain(|finding| finding.identity_stability() == FindingIdentityStability::Strong);
    let retain_diagnostic = budget.max_diagnostics() > 0;
    let mut diagnostics: PolicyDiagnostics = vec![internal_failure_diagnostic(message)].into();
    if !retain_diagnostic {
        diagnostics.clear();
    }
    let completion = PolicyRunCompletion::Failed {
        reasons: vec![reason],
    };
    try_policy_run_with_aggregate_retention(
        policy,
        analysis_type,
        completion,
        findings,
        diagnostics,
        !retain_diagnostic,
        work,
        budget,
        hint,
    )
}

fn preserving_diagnostic_summary(
    result: Result<PolicyRun, PolicyRunError>,
    causes: &PolicyDiagnostics,
) -> Result<PolicyRun, PolicyRunError> {
    result.map(|mut run| {
        // Cause bits and bounded origin evidence survive detail loss.
        run.merge_diagnostic_summary(causes);
        run
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_assembled_run(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    completion: PolicyRunCompletion,
    mut findings: Vec<PolicyFinding>,
    diagnostics: PolicyDiagnostics,
    diagnostics_truncated: bool,
    mut work: PolicyWorkReport,
    failure_message: &str,
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    // Weak identities require an inconclusive stable-anchor run. A failure
    // cannot certify them, but must preserve its actual diagnostic and every
    // strong finding instead of falling through to a generic validation error.
    if matches!(completion, PolicyRunCompletion::Failed { .. }) {
        let count = findings.len();
        findings.retain(|finding| finding.identity_stability() == FindingIdentityStability::Strong);
        work.add_omitted_findings(u64::try_from(count - findings.len()).unwrap_or(u64::MAX));
    }

    let causes = diagnostics.omitted_summary();
    match try_policy_run_with_aggregate_retention(
        policy,
        analysis_type,
        completion,
        findings.clone(),
        diagnostics,
        diagnostics_truncated,
        work.clone(),
        budget,
        hint,
    ) {
        Ok(run) => Ok(run),
        Err(error @ PolicyRunError::RetainedReportBytesExceeded { .. }) => Err(error),
        Err(error) => preserving_diagnostic_summary(
            failed_policy_run_with_findings(
                policy,
                analysis_type,
                findings,
                &format!("{failure_message}: {error:?}"),
                work,
                budget,
                hint,
            ),
            &causes,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn try_policy_run_prefix(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    completion: &PolicyRunCompletion,
    findings: &[PolicyFinding],
    finding_count: usize,
    diagnostics: &PolicyDiagnostics,
    diagnostic_count: usize,
    diagnostics_truncated: bool,
    work: &PolicyWorkReport,
    additional_omitted_findings: u64,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    let mut retained_work = work.clone();
    retained_work.add_retention_omitted_findings(additional_omitted_findings);
    let mut retained_diagnostics = diagnostics.clone();
    retained_diagnostics.truncate(diagnostic_count);
    // Unit products, including assertion file findings, are produced before
    // this ceiling and never persist a policy-declared certainty reason.
    let mut retained_findings = findings[..finding_count].to_vec();
    let declared = policy.definition().metadata.certainty_reason.as_deref();
    if let Some(reason) = declared {
        for finding in &mut retained_findings {
            finding.declare_possible(reason);
        }
    }
    PolicyRun::try_new(
        declared,
        policy.definition().metadata.id.clone(),
        policy.semantic_hash(),
        analysis_type,
        completion.clone(),
        retained_findings,
        retained_diagnostics,
        diagnostics_truncated,
        retained_work,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn try_policy_run_with_aggregate_retention(
    policy: &LoadedPolicy,
    analysis_type: PolicyAnalysisType,
    mut completion: PolicyRunCompletion,
    mut findings: Vec<PolicyFinding>,
    mut diagnostics: PolicyDiagnostics,
    mut diagnostics_truncated: bool,
    mut work: PolicyWorkReport,
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    work.record_finding_refusals(&findings);
    work.record_diagnostic_refusals(&diagnostics);
    let diagnostic_cap_refused =
        normalize_policy_diagnostics_bounded(&mut diagnostics, budget.max_diagnostics());
    if diagnostic_cap_refused {
        work.record_budget_refusal("policy/diagnostics");
    }
    diagnostics_truncated |= diagnostic_cap_refused;
    match try_policy_run_prefix(
        policy,
        analysis_type,
        &completion,
        &findings,
        findings.len(),
        &diagnostics,
        diagnostics.len(),
        diagnostics_truncated,
        &work,
        0,
        budget,
    ) {
        Ok(run) => return Ok(run),
        Err(PolicyRunError::RetainedReportBytesExceeded { .. }) => {}
        Err(error) => return Err(error),
    }

    work.record_budget_refusal("policy/retained_report_bytes");
    // #12105: spend optional display detail before sacrificing any answer.
    // Identity-bearing anchors and hashes are retained by this operation.
    for finding in &mut findings {
        finding.omit_optional_detail();
    }
    diagnostics_truncated |= !diagnostics.is_empty();
    diagnostics.clear(); // The complete semantic/operational cause set survives.
    record_run_incomplete(
        &mut completion,
        &mut diagnostics,
        &mut diagnostics_truncated,
        PolicyIncompleteReason::ReportRetentionBudget,
        "report detail was omitted to satisfy the host aggregate report-retention budget",
        budget,
    );
    // The explanatory diagnostic is detail too. Keep it only if every finding
    // still fits; its typed cause inventory survives either outcome.
    for diagnostic_count in [diagnostics.len(), 0] {
        match try_policy_run_prefix(
            policy,
            analysis_type,
            &completion,
            &findings,
            findings.len(),
            &diagnostics,
            diagnostic_count,
            diagnostics_truncated || diagnostic_count < diagnostics.len(),
            &work,
            0,
            budget,
        ) {
            Ok(run) => return Ok(run),
            Err(PolicyRunError::RetainedReportBytesExceeded { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    diagnostics_truncated |= !diagnostics.is_empty();
    diagnostics.clear();
    let prepared = hint.map(crate::AcceptanceHint::prepare);
    findings.sort_by_cached_key(|finding| {
        crate::acceptance::retention_order(
            prepared.as_ref().map_or(1, |hint| hint.tier(finding)),
            finding,
        )
    });
    let total_findings = findings.len();
    let mut lower = 0_usize;
    let mut upper = total_findings;
    let mut best = None;
    while lower < upper {
        let finding_count = lower + (upper - lower) / 2;
        let additional_omitted =
            u64::try_from(total_findings.saturating_sub(finding_count)).unwrap_or(u64::MAX);
        match try_policy_run_prefix(
            policy,
            analysis_type,
            &completion,
            &findings,
            finding_count,
            &diagnostics,
            0,
            diagnostics_truncated,
            &work,
            additional_omitted,
            budget,
        ) {
            Ok(run) => {
                best = Some(run);
                lower = finding_count.saturating_add(1);
            }
            Err(PolicyRunError::RetainedReportBytesExceeded { .. }) => {
                upper = finding_count;
            }
            Err(error) => return Err(error),
        }
    }
    best.ok_or(PolicyRunError::RetainedReportBytesExceeded {
        max: budget.max_retained_report_bytes(),
    })
}

fn assemble_taint_projection_batch(
    policy: &LoadedPolicy,
    authority: &TaintProjectionAuthority,
    batch: TaintProjectionBatch,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    let engine = batch.engine.clone();
    let scope = batch.scope.clone();
    assemble_taint_run(policy, authority, batch, context, budget)
        .map(|run| run.with_engine(engine).with_scope(scope))
}

fn assemble_taint_run(
    policy: &LoadedPolicy,
    authority: &TaintProjectionAuthority,
    batch: TaintProjectionBatch,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    // Taint and flow share this assembly: one resolved model, one adapter,
    // one projection authority. The sealed analysis type is what decides the
    // run's kind and which evidence variant every finding carries (#2436).
    let analysis_type = authority.analysis_type();
    let input_causes = batch.omitted_diagnostic_summary();
    let mut validated = match validate_taint_batch(authority, batch, budget) {
        Ok(validated) => validated,
        Err(_) => {
            return preserving_diagnostic_summary(
                failed_policy_run(
                    policy,
                    analysis_type,
                    "taint adapter returned facts outside the sealed loaded-policy authority",
                    budget,
                ),
                &input_causes,
            );
        }
    };
    let Some(spec) = policy.resolved_taint() else {
        return preserving_diagnostic_summary(
            failed_policy_run(
                policy,
                analysis_type,
                "loaded taint policy lost its resolved specification during assembly",
                budget,
            ),
            &validated.diagnostics.omitted_summary(),
        );
    };
    let presentation = match TaintPresentationReducer::try_new(&spec.finding_combinations) {
        Ok(presentation) => presentation,
        Err(_) => {
            return preserving_diagnostic_summary(
                failed_policy_run_with_findings(
                    policy,
                    analysis_type,
                    Vec::new(),
                    "taint finding-combination precedence is ambiguous",
                    validated.work,
                    budget,
                    context.acceptance_hint,
                ),
                &validated.diagnostics.omitted_summary(),
            );
        }
    };
    let metadata = &policy.definition().metadata;
    let mut findings = Vec::with_capacity(validated.projections.len());
    if validated
        .projections
        .iter()
        .any(|projection| projection.report.related_truncated)
    {
        validated
            .work
            .record_budget_refusal("policy/related_locations_per_finding");
    }
    'projection: for projection in validated.projections {
        let expected_id = PolicyFindingId::from_taint_anchor(&metadata.id, &projection.anchor);
        let source_fact = &projection.facts.source_facts[0];
        let combination = match presentation.select(
            &source_fact.source_endpoint,
            &projection.facts.sink_endpoint,
        ) {
            Ok(combination) => combination,
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        analysis_type,
                        findings,
                        "taint endpoint pair has no unique presentation winner",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let classification = match reduce_finding_classification(
            policy.definition().classification.as_ref(),
            ClassificationProjection::taint_pair(
                &source_fact.source_categories,
                &projection.facts.sink_categories,
                &projection.facts.reached_source_labels,
                &projection.facts.sink_tags,
                &projection.facts.sink_impacts,
                combination.map(|value| &value.id),
            ),
            combination,
        ) {
            Ok(classification) => classification,
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        analysis_type,
                        findings,
                        "taint classification could not be reduced from pair-local facts",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let mut source_scenarios = projection
            .facts
            .source_facts
            .iter()
            .flat_map(|fact| fact.source_scenario_ids.iter().cloned())
            .collect::<Vec<_>>();
        source_scenarios.sort();
        source_scenarios.dedup();
        let source_scenario_set_hash = match super::cvss::SourceScenarioSetHash::try_from_scenarios(
            source_scenarios.clone(),
        ) {
            Ok(hash) => hash,
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        analysis_type,
                        findings,
                        "taint pair scenario identity could not be reconstructed",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let mut retained_evidence_refs =
            projected_core_evidence_refs(&projection.report, &projection.origins);
        let organizational_risk = match reduce_organizational_risk(
            context.organizational_risk,
            &metadata.id,
            &expected_id,
            &source_scenarios,
            budget,
        ) {
            OrganizationalRiskReduction::Selected(assessment) => assessment,
            OrganizationalRiskReduction::BudgetExceeded => {
                record_run_incomplete(
                    &mut validated.completion,
                    &mut validated.diagnostics,
                    &mut validated.diagnostics_truncated,
                    PolicyIncompleteReason::OrganizationalRiskOverlayBudget,
                    "organizational-risk overlays exceed the host evaluation budget",
                    budget,
                );
                None
            }
            OrganizationalRiskReduction::Conflict => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_reason(
                        policy,
                        analysis_type,
                        findings,
                        PolicyFailureReason::ConflictingOrganizationalRiskOverlay,
                        "applicable organizational-risk overlays have conflicting maximal assessments",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let (organizational_risk, organizational_risk_omitted_evidence_refs) =
            retain_organizational_risk_evidence(
                organizational_risk,
                &mut retained_evidence_refs,
                budget,
            );
        let Some(available_for_evidence) = available_for_core_evidence(
            &classification,
            &projection.report.proof,
            organizational_risk.as_ref(),
            budget,
        ) else {
            omit_finding_for_report_budget(
                &mut validated.completion,
                &mut validated.diagnostics,
                &mut validated.diagnostics_truncated,
                &mut validated.work,
                "valid taint evidence exceeded the host report-retention budget",
                budget,
            );
            continue;
        };
        let evidence = largest_fitting_future_evidence_prefix(
            source_scenarios.len(),
            budget.max_projection_scenario_memberships(),
            available_for_evidence,
            |retained, scenarios_truncated, omitted_scenarios_lower_bound| {
                TaintFindingEvidence::try_new_with_threat_model(
                    projection.analysis_finding_id.clone(),
                    projection.anchor.clone(),
                    projection.sink.clone(),
                    source_fact.source_endpoint.clone(),
                    projection.facts.sink_endpoint.clone(),
                    source_fact.source_display_name.clone(),
                    source_fact.source_threat_model,
                    projection.facts.sink_display_name.clone(),
                    source_fact.source_categories.clone(),
                    projection.facts.sink_categories.clone(),
                    combination.map(|value| value.id.clone()),
                    projection.facts.sink_tags.clone(),
                    projection.facts.sink_impacts.clone(),
                    projection.facts.reached_source_labels.clone(),
                    projection.origins.clone(),
                    projection.origins_truncated,
                    source_scenarios[..retained].to_vec(),
                    scenarios_truncated,
                    omitted_scenarios_lower_bound,
                    source_scenario_set_hash,
                    projection.witness_refs.clone(),
                    projection.witness_refs_truncated,
                    projection.facts.semantic_hash,
                    budget,
                )
            },
        );
        let (evidence, omitted_source_scenarios_lower_bound) = match evidence {
            Ok(Some(value)) => value,
            Ok(None) => {
                omit_finding_for_report_budget(
                    &mut validated.completion,
                    &mut validated.diagnostics,
                    &mut validated.diagnostics_truncated,
                    &mut validated.work,
                    "valid taint evidence exceeded the host report-retention budget",
                    budget,
                );
                continue 'projection;
            }
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        analysis_type,
                        findings,
                        "validated taint facts could not be sealed as finding evidence",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let cvss_retained_bytes = available_for_evidence
            .checked_sub(evidence.retained_size())
            .expect("bounded evidence selection fits the available byte budget");
        let (cvss, cvss_omitted_evidence_refs) = match reduce_cvss_for_finding(
            policy,
            CvssFindingProjection::Taint {
                anchor: &projection.anchor,
                projection: &projection.facts,
                sources: &projection.facts.source_facts,
            },
            context.cvss_overlays,
            &retained_evidence_refs,
            evidence.source_scenarios(),
            cvss_retained_bytes,
            budget,
        ) {
            Ok(outcome) => {
                if let Some(reason) = outcome.incomplete_reason {
                    record_run_incomplete(
                        &mut validated.completion,
                        &mut validated.diagnostics,
                        &mut validated.diagnostics_truncated,
                        reason,
                        "CVSS reduction exceeded its bounded evaluation budget",
                        budget,
                    );
                }
                debug_assert_eq!(
                    outcome.evidence_refs_truncated,
                    outcome.omitted_evidence_refs_lower_bound > 0
                );
                (outcome.assessment, outcome.omitted_evidence_refs)
            }
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        analysis_type,
                        findings,
                        "CVSS reduction rejected a validated taint projection",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let severity_spec = combination
            .and_then(|value| value.severity.as_ref())
            .unwrap_or(&metadata.severity);
        let severity = finding_severity(severity_spec, cvss.as_ref());
        let message = match combination {
            Some(combination) => combination.message.clone(),
            None => match &metadata.message {
                PolicyMessageSpec::Static { text } => text.clone(),
                PolicyMessageSpec::Generated { .. } => format!(
                    "{} can reach {}",
                    source_fact.source_display_name, projection.facts.sink_display_name
                ),
            },
        };
        let report = projection.report;
        let omitted_evidence_refs_lower_bound = combined_evidence_omission_lower_bound(
            report.omitted_evidence_refs_lower_bound,
            &organizational_risk_omitted_evidence_refs,
            &cvss_omitted_evidence_refs,
        );
        let completeness = finding_completeness_with_omission(
            report.completeness,
            omitted_source_scenarios_lower_bound
                .max(u64::from(cvss.as_ref().is_some_and(
                    super::cvss::CvssAssessmentSet::has_truncated_source_scenarios,
                ))),
            FindingIncompleteReason::SourceScenariosTruncated,
        );
        let display_path = report.display_path;
        debug_assert!(display_path.as_ref().is_none_or(|path| {
            path.witness_ids().iter().all(|witness_id| {
                report
                    .witnesses
                    .iter()
                    .any(|witness| witness.id() == witness_id)
            })
        }));
        let completeness = if metadata.proven_subset_reason.is_some() {
            finding_completeness_with_declared_non_exhaustiveness(completeness)
        } else {
            completeness
        };
        let finding = PolicyFinding::try_new_shedding_detail(
            metadata.id.clone(),
            policy.semantic_hash(),
            severity,
            message,
            classification,
            report.certainty,
            finding_completeness_with_omission(
                completeness,
                omitted_evidence_refs_lower_bound,
                FindingIncompleteReason::EvidenceTruncated,
            ),
            report.primary,
            report.related,
            report.related_truncated,
            report.omitted_related_locations_lower_bound,
            match analysis_type {
                PolicyAnalysisType::Flow => PolicyFindingEvidence::Flow {
                    evidence: FlowFindingEvidence::new(evidence),
                },
                _ => PolicyFindingEvidence::Taint { evidence },
            },
            omitted_evidence_refs_lower_bound > 0,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            report.proof,
            report.witnesses,
            report.witnesses_truncated,
            report.omitted_witnesses_lower_bound,
            budget,
        )
        .and_then(|(finding, detail_omitted)| {
            finding
                .with_evaluation_location(report.evaluation_location)
                .with_value_type_barrier_notes(report.value_type_barrier_notes, budget)
                .and_then(|finding| {
                    finding.with_model_attribution_shedding_detail(
                        projection.model_attribution.clone(),
                        budget,
                    )
                })
                .map(|(finding, attribution_omitted)| {
                    (finding, detail_omitted || attribution_omitted)
                })
        });
        match finding {
            Ok((mut finding, detail_omitted)) if finding.id() == expected_id => {
                if detail_omitted {
                    record_detail_retention(
                        &mut validated.completion,
                        &mut validated.diagnostics,
                        &mut validated.work,
                    );
                }
                finding.attach_display_path(display_path);
                findings.push(finding);
            }
            Err(error) if error.is_budget_limit_exceeded() => {
                omit_finding_for_report_budget(
                    &mut validated.completion,
                    &mut validated.diagnostics,
                    &mut validated.diagnostics_truncated,
                    &mut validated.work,
                    "a valid taint finding exceeded the host report-retention budget",
                    budget,
                );
            }
            Ok(_) | Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        analysis_type,
                        findings,
                        "a validated taint projection could not be retained as a policy finding",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        }
    }
    if let Some(reason) = metadata.proven_subset_reason.as_deref() {
        apply_declared_subset_to_run(
            reason,
            &mut validated.completion,
            &mut validated.diagnostics,
            &mut validated.diagnostics_truncated,
            budget,
        );
    }
    let mut run = finish_assembled_run(
        policy,
        analysis_type,
        validated.completion,
        findings,
        validated.diagnostics,
        validated.diagnostics_truncated,
        validated.work,
        "taint evaluation produced an invalid policy run",
        budget,
        context.acceptance_hint,
    )?;
    run.set_authored_arm_closures(validated.authored_arm_closures);
    Ok(run)
}

fn assemble_typestate_projection_batch(
    policy: &LoadedPolicy,
    authority: &TypestateProjectionAuthority,
    batch: TypestateProjectionBatch,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
) -> Result<PolicyRun, PolicyRunError> {
    let input_causes = batch.omitted_diagnostic_summary();
    let mut validated = match validate_typestate_batch(authority, batch, budget) {
        Ok(validated) => validated,
        Err(_) => {
            return preserving_diagnostic_summary(
                failed_policy_run(
                    policy,
                    PolicyAnalysisType::Typestate,
                    "typestate adapter returned facts outside the sealed loaded-policy authority",
                    budget,
                ),
                &input_causes,
            );
        }
    };
    let metadata = &policy.definition().metadata;
    let message = match &metadata.message {
        PolicyMessageSpec::Static { text } => text.clone(),
        PolicyMessageSpec::Generated { .. } => {
            return preserving_diagnostic_summary(
                failed_policy_run_with_findings(
                    policy,
                    PolicyAnalysisType::Typestate,
                    Vec::new(),
                    "typestate policies require static report text",
                    validated.work,
                    budget,
                    context.acceptance_hint,
                ),
                &validated.diagnostics.omitted_summary(),
            );
        }
    };
    let mut original_counts = HashMap::new();
    if validated.subjects.is_some() {
        for projection in &validated.projections {
            *original_counts
                .entry(PolicyFindingId::from_typestate_anchor(
                    &metadata.id,
                    &projection.anchor,
                ))
                .or_default() += 1;
        }
    }
    let mut findings = Vec::with_capacity(validated.projections.len());
    if validated
        .projections
        .iter()
        .any(|projection| projection.report.related_truncated)
    {
        validated
            .work
            .record_budget_refusal("policy/related_locations_per_finding");
    }
    'projection: for projection in validated.projections {
        let expected_id = PolicyFindingId::from_typestate_anchor(&metadata.id, &projection.anchor);
        let expectation = match &projection.facts.violation {
            TypestateViolationEvidence::TerminalExpectation { expectation_id, .. } => {
                Some(expectation_id)
            }
            TypestateViolationEvidence::ErrorTransition { .. } => None,
        };
        let classification = match reduce_finding_classification(
            policy.definition().classification.as_ref(),
            ClassificationProjection::typestate(&projection.facts.source_categories, expectation),
            None,
        ) {
            Ok(classification) => classification,
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        PolicyAnalysisType::Typestate,
                        findings,
                        "typestate classification could not be reduced from exact violation facts",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let mut retained_evidence_refs = projected_core_evidence_refs(&projection.report, &[]);
        let organizational_risk = match reduce_organizational_risk(
            context.organizational_risk,
            &metadata.id,
            &expected_id,
            &[],
            budget,
        ) {
            OrganizationalRiskReduction::Selected(assessment) => assessment,
            OrganizationalRiskReduction::BudgetExceeded => {
                record_run_incomplete(
                    &mut validated.completion,
                    &mut validated.diagnostics,
                    &mut validated.diagnostics_truncated,
                    PolicyIncompleteReason::OrganizationalRiskOverlayBudget,
                    "organizational-risk overlays exceed the host evaluation budget",
                    budget,
                );
                None
            }
            OrganizationalRiskReduction::Conflict => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_reason(
                        policy,
                        PolicyAnalysisType::Typestate,
                        findings,
                        PolicyFailureReason::ConflictingOrganizationalRiskOverlay,
                        "applicable organizational-risk overlays have conflicting maximal assessments",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let (organizational_risk, organizational_risk_omitted_evidence_refs) =
            retain_organizational_risk_evidence(
                organizational_risk,
                &mut retained_evidence_refs,
                budget,
            );
        let Some(available_for_evidence) = available_for_core_evidence(
            &classification,
            &projection.report.proof,
            organizational_risk.as_ref(),
            budget,
        ) else {
            omit_finding_for_report_budget(
                &mut validated.completion,
                &mut validated.diagnostics,
                &mut validated.diagnostics_truncated,
                &mut validated.work,
                "valid typestate evidence exceeded the host report-retention budget",
                budget,
            );
            continue;
        };
        let evidence = largest_fitting_future_evidence_prefix(
            projection.facts.scenario_ids.len(),
            budget.max_projection_scenario_memberships(),
            available_for_evidence,
            |retained, scenarios_truncated, omitted_scenarios_lower_bound| {
                TypestateFindingEvidence::try_new(
                    projection.analysis_finding_id.clone(),
                    projection.anchor.clone(),
                    projection.facts.protocol_hash,
                    projection.facts.binding_plan_hash,
                    projection.subject.clone(),
                    projection.facts.source_endpoint.clone(),
                    projection.facts.violation_site.clone(),
                    projection.facts.violation.clone(),
                    projection.facts.scenario_ids[..retained].to_vec(),
                    scenarios_truncated,
                    omitted_scenarios_lower_bound,
                    projection.facts.scenario_set_hash,
                    projection.witness_refs.clone(),
                    projection.witness_refs_truncated,
                    projection.facts.semantic_hash,
                    budget,
                )
            },
        );
        let (evidence, omitted_typestate_scenarios_lower_bound) = match evidence {
            Ok(Some(value)) => value,
            Ok(None) => {
                omit_finding_for_report_budget(
                    &mut validated.completion,
                    &mut validated.diagnostics,
                    &mut validated.diagnostics_truncated,
                    &mut validated.work,
                    "valid typestate evidence exceeded the host report-retention budget",
                    budget,
                );
                continue 'projection;
            }
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        PolicyAnalysisType::Typestate,
                        findings,
                        "validated typestate facts could not be sealed as finding evidence",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let cvss_retained_bytes = available_for_evidence
            .checked_sub(evidence.retained_size())
            .expect("bounded evidence selection fits the available byte budget");
        let (cvss, cvss_omitted_evidence_refs) = match reduce_cvss_for_finding(
            policy,
            CvssFindingProjection::Typestate {
                anchor: &projection.anchor,
                projection: &projection.facts,
            },
            context.cvss_overlays,
            &retained_evidence_refs,
            &[],
            cvss_retained_bytes,
            budget,
        ) {
            Ok(outcome) => {
                if let Some(reason) = outcome.incomplete_reason {
                    record_run_incomplete(
                        &mut validated.completion,
                        &mut validated.diagnostics,
                        &mut validated.diagnostics_truncated,
                        reason,
                        "CVSS reduction exceeded its bounded evaluation budget",
                        budget,
                    );
                }
                debug_assert_eq!(
                    outcome.evidence_refs_truncated,
                    outcome.omitted_evidence_refs_lower_bound > 0
                );
                (outcome.assessment, outcome.omitted_evidence_refs)
            }
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        PolicyAnalysisType::Typestate,
                        findings,
                        "CVSS reduction rejected a validated typestate projection",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        };
        let severity = finding_severity(&metadata.severity, cvss.as_ref());
        let report = projection.report;
        let omitted_evidence_refs_lower_bound = combined_evidence_omission_lower_bound(
            report.omitted_evidence_refs_lower_bound,
            &organizational_risk_omitted_evidence_refs,
            &cvss_omitted_evidence_refs,
        );
        let completeness = finding_completeness_with_omission(
            report.completeness,
            omitted_typestate_scenarios_lower_bound,
            FindingIncompleteReason::TypestateScenariosTruncated,
        );
        let finding = PolicyFinding::try_new_shedding_detail(
            metadata.id.clone(),
            policy.semantic_hash(),
            severity,
            message.clone(),
            classification,
            report.certainty,
            finding_completeness_with_omission(
                completeness,
                omitted_evidence_refs_lower_bound,
                FindingIncompleteReason::EvidenceTruncated,
            ),
            report.primary,
            report.related,
            report.related_truncated,
            report.omitted_related_locations_lower_bound,
            PolicyFindingEvidence::Typestate { evidence },
            omitted_evidence_refs_lower_bound > 0,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            report.proof,
            report.witnesses,
            report.witnesses_truncated,
            report.omitted_witnesses_lower_bound,
            budget,
        )
        .and_then(|(finding, detail_omitted)| {
            finding
                .with_model_attribution_shedding_detail(
                    projection.model_attribution.clone(),
                    budget,
                )
                .map(|(finding, attribution_omitted)| {
                    (finding, detail_omitted || attribution_omitted)
                })
        });
        match finding {
            Ok((finding, detail_omitted)) if finding.id() == expected_id => {
                if detail_omitted {
                    record_detail_retention(
                        &mut validated.completion,
                        &mut validated.diagnostics,
                        &mut validated.work,
                    );
                }
                findings.push(finding);
            }
            Err(error) if error.is_budget_limit_exceeded() => {
                omit_finding_for_report_budget(
                    &mut validated.completion,
                    &mut validated.diagnostics,
                    &mut validated.diagnostics_truncated,
                    &mut validated.work,
                    "a valid typestate finding exceeded the host report-retention budget",
                    budget,
                );
            }
            Ok(_) | Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_findings(
                        policy,
                        PolicyAnalysisType::Typestate,
                        findings,
                        "a validated typestate projection could not be retained as a policy finding",
                        validated.work,
                        budget,
                        context.acceptance_hint,
                    ),
                    &validated.diagnostics.omitted_summary(),
                );
            }
        }
    }
    let subjects = validated.subjects.take();
    let run = finish_assembled_run(
        policy,
        PolicyAnalysisType::Typestate,
        validated.completion,
        findings,
        validated.diagnostics,
        validated.diagnostics_truncated,
        validated.work,
        "typestate evaluation produced an invalid policy run",
        budget,
        context.acceptance_hint,
    )?;
    let Some(mut subjects) = subjects else {
        return Ok(run);
    };
    // A finding validation or retention dropped leaves its site partial.
    subjects.retain_findings(&original_counts, run.findings());
    run.with_subjects(subjects, budget)
}

/// A diagnostic-neutral match candidate ready for public finding assembly.
///
/// Keeping this crate-private prevents raw query rows or endpoint matches from
/// becoming diagnostics without policy metadata and evaluation context.
#[derive(Debug)]
pub(crate) struct EvaluatedMatchCandidate {
    pub(crate) id: PolicyFindingId,
    pub(crate) location: PolicySourceLocation,
    pub(crate) related: Vec<RelatedPolicyLocation>,
    pub(crate) related_omissions: brokk_bifrost_core::omission::OmissionCount,
    pub(crate) certainty: FindingCertainty,
    pub(crate) completeness: FindingCompleteness,
    pub(crate) evidence: MatchFindingEvidence,
    pub(crate) proof: ProofMetadata,
    pub(crate) call_path_evidence:
        Option<brokk_bifrost_rql_api::structural::results::CallPathEvidence>,
}

/// The bounded result of one and only one detailed CodeQuery execution.
#[derive(Debug)]
pub(crate) struct EvaluatedMatchPolicy {
    pub(crate) candidates: Vec<EvaluatedMatchCandidate>,
    pub(crate) completion: PolicyRunCompletion,
    pub(crate) diagnostics: PolicyDiagnostics,
    pub(crate) diagnostics_truncated: bool,
    pub(crate) work: PolicyWorkReport,
}

/// The work metric that reports a match policy's candidate count.
///
/// The value is the number of distinct sites the pattern's anchor seeds
/// selected in the evaluated scope, counted from the rows the seeds emitted
/// before any later step. A union counts every operand; an intersect, except or
/// correlate counts operand zero only, because the other operands hold
/// exclusions or configuration, not candidates. A site counts once however many
/// seeds or branches reach it. It is the same for a cold run and for a run that
/// sums stored units, and it is report-only: no completion, admission or
/// finding depends on it. A run with no measurement carries no such metric; in
/// particular, an incremental run whose call reachability operators are not all
/// on the anchor spine does not measure it, because summing their sources could
/// include an excluded operand.
const MATCH_CANDIDATE_SITES_METRIC: &str = "query.match.candidate_sites";

/// Evaluate one match policy unit by unit, or in full with a stated reason.
///
/// Widening is never silent and never a diagnostic: the policy is evaluated
/// exactly as a run without any units would evaluate it, and the reason is
/// reported beside the report rather than inside it.
fn evaluate_match_policy_by_unit(
    policy: &LoadedPolicy,
    incremental: &PolicyIncrementalContext<'_>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    subject_batch: Option<&SubjectQueryBatch<'_>>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> EvaluatedMatchPolicy {
    let mut attempt = UnitAttempt::default();
    let policy_id = policy.definition().metadata.id.clone();
    let (evaluated, reason) = match sliced_match_candidates(
        policy,
        incremental,
        context,
        budget,
        subject_batch,
        &mut attempt,
        anchor_hosts,
    ) {
        Ok(mut evaluated) => {
            append_match_guard_load_notes(policy, &mut evaluated);
            (evaluated, None)
        }
        Err(reason) => (
            widened_match_candidates(policy, context, budget, subject_batch, anchor_hosts),
            Some(reason),
        ),
    };
    let run = attempt.into_run(policy_id, reason);
    note_incremental_run(&run, incremental);
    incremental.record_run(run);
    evaluated
}

/// Report one policy's reuse under `BIFROST_TIMING`.
///
/// The counts are in the review either way; what only this reports is the
/// verdict log's running totals, which are how many reuse decisions this
/// evaluation has earned against how many rebuilds it has forced. Costs one
/// relaxed load when timing is off.
fn note_incremental_run(run: &PolicyIncrementalRun, incremental: &PolicyIncrementalContext<'_>) {
    brokk_bifrost_analysis::profiling::note_with(|| {
        let (retained, invalidated) = incremental.verdicts().totals();
        format!(
            "policy.units policy={} mode={} total={} reused={} recomputed={} unbounded={} widened={} detail={} verdicts_retained={retained} verdicts_invalidated={invalidated}",
            run.policy_id,
            run.mode.stable_label(),
            run.units_total,
            run.units_reused,
            run.units_recomputed,
            run.units_unbounded,
            run.widen_reason.map_or("none", WidenReason::stable_label),
            run.widen_detail.map_or(
                "none",
                brokk_bifrost_rql_api::query::partition::PlanWidenDetail::stable_label
            ),
        )
    });
}

/// Evaluate one match policy as the merge of one execution per seed file.
///
/// `Err` is the demand to evaluate the whole policy instead, with the reason
/// that demand exists. `Ok` is a product that equals the whole execution's:
/// every unit was exhaustive, diagnostic-free and fully attributed, and the
/// merged counters proved that no cumulative cap the whole execution enforces
/// was reached.
fn sliced_match_candidates(
    policy: &LoadedPolicy,
    incremental: &PolicyIncrementalContext<'_>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    subject_batch: Option<&SubjectQueryBatch<'_>>,
    attempt: &mut UnitAttempt,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Result<EvaluatedMatchPolicy, WidenReason> {
    let query = match match_policy_query(policy) {
        Ok(query) => query,
        Err(refusal) => return Ok(refusal.into_run(budget)),
    };
    let executable = match executable_match_query(query, budget) {
        Ok(executable) => executable,
        Err(refusal) => return Ok(refusal.into_run(budget)),
    };
    let limits = budget.query_limits();
    // Computed once per policy: every unit hands the same whole-workspace
    // enumeration to the scanners that still need it, which is what keeps
    // unit-wise execution linear in the file count.
    let workspace_files = context.analyzer.analyzed_files();
    // The guard-binding source must be attached on this route as on the whole
    // and shared routes, or sliced and from-scratch runs disagree.
    let flow_resources = policy_flow_resources(policy, context.flow_resources(), budget);
    let execution = UnitQueryExecution {
        memory_budget: context.execution_memory_budget(budget),
        flow_state: flow_resources.clone(),
        analyzer: context.analyzer,
        workspace: context.workspace,
        cancellation: context.cancellation,
        limits,
        workspace_files: &workspace_files,
        depth_opt_in: policy.definition().completion_on_depth_bound_reached,
        barrier_out_at_sinks: policy.definition().barrier_out_at_sinks(),
        subject_batch,
        guard_identity: crate::evaluator::assertion::match_guard_batch_identity(policy),
    };
    let mut reuse = UnitReuse::new(policy, incremental, budget, &flow_resources)
        .with_memory_budget(execution.memory_budget.clone());
    let sliced = super::unit_execution::sliced_query_units_with_observer(
        policy,
        &executable,
        &mut reuse,
        &execution,
        SeedPartition::seed,
        attempt,
        subject_anchor_verifier(policy, anchor_hosts),
    )?;
    reuse.commit_attempt_units(attempt, sliced.keys);
    let merged = sliced.merged;
    let completion = merged.completion();
    assert_depth_status_key_invariant(
        query,
        policy.definition().completion_on_depth_bound_reached,
        merged.depth_bound_status,
    );
    Ok(adapt_match_execution(
        &policy.definition().metadata.id,
        &executable,
        &merged.gap_receipt,
        &merged.gap_sites,
        binding_output_class(&executable.plan),
        policy.definition().completion_on_depth_bound_reached,
        merged.depth_bound_status,
        merged.items,
        merged.evidence,
        &merged.diagnostics,
        completion,
        merged.work,
        merged.budgeted_work.candidate_sites,
        budget,
    ))
}

struct LoadedMatchGuardBindingSource {
    match_guards: Vec<crate::resolved::ResolvedMatchGuardBarrier>,
    resolved_selectors: Vec<crate::resolved::ResolvedPolicySelector>,
    flow_state: brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    memory_budget: Arc<ExecutionMemoryBudget>,
    query_limits: brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits,
    max_selector_results: usize,
}

impl brokk_bifrost_rql_api::structural::search::guards::MatchGuardBindingSource
    for LoadedMatchGuardBindingSource
{
    fn bindings_for_procedure(
        &self,
        workspace: &WorkspaceAnalyzer,
        cancellation: &CancellationToken,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ) -> Result<brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::CompiledGuardBindings, String>{
        let _memory_scope = PolicyMemoryScope::install(Arc::clone(&self.memory_budget));
        crate::taint_policy::guard_barriers::bind_match_guard_barriers_in(
            workspace,
            &self.flow_state,
            self.query_limits,
            self.max_selector_results,
            cancellation,
            &self.match_guards,
            &self.resolved_selectors,
            procedure,
        )
    }
}

fn policy_flow_resources(
    policy: &LoadedPolicy,
    base: brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    budget: &PolicyBudget,
) -> brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources {
    if policy
        .match_guards()
        .iter()
        .all(|guard| guard.tokens.is_empty())
    {
        return base;
    }
    let source = Arc::new(LoadedMatchGuardBindingSource {
        match_guards: policy.match_guards().to_vec(),
        resolved_selectors: policy.resolved_selectors().to_vec(),
        flow_state: base.clone(),
        memory_budget: policy_memory_budget(budget.max_pipeline_bytes()),
        query_limits: budget.query_limits(),
        max_selector_results: budget.max_selector_results(),
    });
    base.with_guard_bindings(Some(source))
}

fn append_match_guard_load_notes(policy: &LoadedPolicy, evaluated: &mut EvaluatedMatchPolicy) {
    for note in policy.match_guard_load_notes() {
        if let Ok(diagnostic) = PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::GuardRemovalVocabularyNote,
            PolicyDiagnosticSeverity::Note,
            PolicyDiagnosticImpact::Advisory,
            note.message.clone(),
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        ) {
            evaluated.diagnostics.push(diagnostic);
        }
    }
}

/// Evaluate one match policy in full without recording a unit.
///
/// The execution is the whole-workspace one -- the same entry point the
/// sliced path uses, with the seed enumeration not narrowed, which is what
/// every non-incremental run already does. A widened execution cannot produce a
/// reusable unit: its read set is workspace-wide and cannot survive an edit,
/// while the base evaluation's finding identities already serve the warm diff
/// join.
fn widened_match_candidates(
    policy: &LoadedPolicy,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    subject_batch: Option<&SubjectQueryBatch<'_>>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> EvaluatedMatchPolicy {
    let query = match match_policy_query(policy) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_run(budget),
    };
    let executable = match executable_match_query(query, budget) {
        Ok(executable) => executable,
        Err(refusal) => return refusal.into_run(budget),
    };
    let flow_resources = policy_flow_resources(policy, context.flow_resources(), budget);
    let memory_budget = context.execution_memory_budget(budget);
    let verifier = subject_anchor_verifier(policy, anchor_hosts);
    // Another widened consumer of the same selector runs this same execution,
    // so the batch keeps its whole-workspace unit under no seed file.
    let shared = subject_batch.and_then(|batch| {
        batch.query_units_with_guards(
            &executable,
            context.analyzer,
            context.workspace,
            budget.query_limits(),
            policy.definition().completion_on_depth_bound_reached,
            policy.definition().barrier_out_at_sinks(),
            crate::evaluator::assertion::match_guard_batch_identity(policy),
        )
    });
    let execute = || {
        let scope = CodeQueryExecutionScope::whole_workspace()
            .with_execution_memory_budget(memory_budget.clone())
            .with_refusal_subject_limit(Some(budget.max_related_locations_per_finding()))
            .with_depth_bound_status(policy.definition().completion_on_depth_bound_reached)
            .with_barrier_out_at_sinks(policy.definition().barrier_out_at_sinks());
        let scope = match &shared {
            Some(shared) => shared.observe_scope(scope),
            None => observe_primary_scope(scope, verifier.as_ref()),
        };
        execute_code_query_unit(
            context.analyzer,
            flow_resources.clone(),
            context.workspace,
            &executable,
            budget.query_limits(),
            context.cancellation,
            scope,
        )
    };
    let product = match &shared {
        Some(shared) => shared.execute(
            None,
            context.analyzer,
            context.cancellation,
            &memory_budget,
            execute,
        ),
        None => execute(),
    };
    let mut items = Vec::with_capacity(product.rows.len());
    let mut evidence = Vec::with_capacity(product.rows.len());
    for row in product.rows {
        items.push(row.item);
        evidence.push(row.evidence);
    }
    assert_depth_status_key_invariant(
        query,
        policy.definition().completion_on_depth_bound_reached,
        product.depth_bound_status,
    );
    let mut evaluated = adapt_match_execution(
        &policy.definition().metadata.id,
        &executable,
        &product.gap_receipt,
        &product.gap_sites,
        binding_output_class(&executable.plan),
        policy.definition().completion_on_depth_bound_reached,
        product.depth_bound_status,
        items,
        evidence,
        &product.diagnostics,
        product.completion,
        product.work,
        product.budgeted_work.candidate_sites,
        budget,
    );
    append_match_guard_load_notes(policy, &mut evaluated);
    evaluated
}

/// The authored query of a match policy, or the failure that stops it.
fn match_policy_query(
    policy: &LoadedPolicy,
) -> Result<&brokk_bifrost_rql_api::query::CodeQuery, MatchPolicyRefusal> {
    if !matches!(policy.definition().analysis, PolicyAnalysis::Match { .. }) {
        return Err(MatchPolicyRefusal {
            reason: PolicyFailureReason::InvalidExecutionPlan,
            message: "match evaluation requires a match policy",
        });
    }
    let Some(selector) = policy
        .resolved_selectors()
        .iter()
        .find(|selector| selector.path.as_str() == MATCH_SELECTOR_PATH)
    else {
        return Err(MatchPolicyRefusal {
            reason: PolicyFailureReason::InternalInvariant,
            message: "resolved match policy is missing /analysis/selector",
        });
    };
    let Some((_, query)) = selector.as_query() else {
        return Err(MatchPolicyRefusal {
            reason: PolicyFailureReason::InvalidExecutionPlan,
            message: "match policies require a query selector; row selectors are endpoint-only",
        });
    };
    Ok(query)
}

/// The selector the match evaluator actually executes, if it is a code query.
pub(crate) fn compiled_match_query(
    policy: &LoadedPolicy,
) -> Option<&brokk_bifrost_rql_api::query::CodeQuery> {
    match_policy_query(policy).ok()
}

/// Evaluate the match selector stored in a fully resolved policy.
#[cfg(test)]
pub(crate) fn evaluate_match_policy_candidates(
    policy: &LoadedPolicy,
    flow_state: impl Into<
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    > + Clone,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
) -> EvaluatedMatchPolicy {
    let anchor_hosts = crate::anchor_verifier::AnchorHostCache::new(None);
    evaluate_match_policy_candidates_with_hosts(
        policy,
        flow_state,
        analyzer,
        workspace,
        budget,
        cancellation,
        &anchor_hosts,
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_match_policy_candidates_with_hosts(
    policy: &LoadedPolicy,
    flow_state: impl Into<
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    > + Clone,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> EvaluatedMatchPolicy {
    let _memory_scope =
        PolicyMemoryScope::install(policy_memory_budget(budget.max_pipeline_bytes()));
    let flow_state = policy_flow_resources(policy, flow_state.into(), budget);
    let query = match match_policy_query(policy) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_run(budget),
    };
    let verifier = subject_anchor_verifier(policy, anchor_hosts);
    let mut evaluated = evaluate_match_query_candidates_in_scope(
        &policy.definition().metadata.id,
        policy.definition().completion_on_depth_bound_reached,
        &flow_state,
        analyzer,
        workspace,
        query,
        budget,
        cancellation,
        observe_primary_scope(
            CodeQueryExecutionScope::whole_workspace()
                .with_execution_memory_budget(policy_memory_budget(budget.max_pipeline_bytes()))
                .with_barrier_out_at_sinks(policy.definition().barrier_out_at_sinks()),
            verifier.as_ref(),
        ),
    );
    append_match_guard_load_notes(policy, &mut evaluated);
    evaluated
}

/// Evaluate a match policy without units from the batch's one whole execution
/// of its selector.
///
/// The batch executes exactly what `evaluate_match_query_candidates` does --
/// the eager whole-workspace execution, projected into unit rows -- so the
/// adapted candidates are the same whichever consumer executed it.
fn shared_match_candidates(
    policy: &LoadedPolicy,
    batch: &SubjectQueryBatch<'_>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
) -> EvaluatedMatchPolicy {
    let query = match match_policy_query(policy) {
        Ok(query) => query,
        Err(refusal) => return refusal.into_run(budget),
    };
    let executable = match executable_match_query(query, budget) {
        Ok(executable) => executable,
        Err(refusal) => return refusal.into_run(budget),
    };
    let flow_resources = policy_flow_resources(policy, context.flow_resources(), budget);
    let rows = batch.execute_with_guards(
        &executable,
        context,
        flow_resources,
        budget,
        policy.definition().completion_on_depth_bound_reached,
        policy.definition().barrier_out_at_sinks(),
        crate::evaluator::assertion::match_guard_batch_identity(policy),
    );
    assert_depth_status_key_invariant(
        query,
        policy.definition().completion_on_depth_bound_reached,
        rows.depth_bound_status,
    );
    let mut evaluated = adapt_match_execution(
        &policy.definition().metadata.id,
        &executable,
        &rows.gap_receipt,
        &rows.gap_sites,
        binding_output_class(&executable.plan),
        policy.definition().completion_on_depth_bound_reached,
        rows.depth_bound_status,
        rows.items.clone(),
        rows.evidence.clone(),
        &rows.diagnostics,
        rows.completion.clone(),
        rows.work,
        rows.candidate_sites,
        budget,
    );
    append_match_guard_load_notes(policy, &mut evaluated);
    evaluated
}

/// Why a match policy stopped before it executed anything.
///
/// Carried instead of the built `EvaluatedMatchPolicy` because the refusal is
/// two words and the run it becomes is two hundred bytes; the caller mints the
/// run at the one place it returns.
#[derive(Debug, Clone, Copy)]
struct MatchPolicyRefusal {
    reason: PolicyFailureReason,
    message: &'static str,
}

impl MatchPolicyRefusal {
    /// The failed run this refusal states.
    fn into_run(self, budget: &PolicyBudget) -> EvaluatedMatchPolicy {
        failed_before_execution(self.reason, self.message, budget)
    }
}

/// The exact query a match policy executes, or the failure that stops it.
///
/// Every path a match policy takes -- one whole execution, or one execution
/// per seed file -- runs this query and no other, so a sliced run and a whole
/// run cannot differ by their result detail, their row limit, or which plans
/// they refuse.
fn executable_match_query(
    query: &brokk_bifrost_rql_api::query::CodeQuery,
    budget: &PolicyBudget,
) -> Result<brokk_bifrost_rql_api::query::CodeQuery, MatchPolicyRefusal> {
    // A union of different row kinds yields rows of every branch's kind, so
    // every kind must be a positive terminal domain on its own (#5352).
    let Ok(row_kinds) = query.validate_row_kinds() else {
        return Err(MatchPolicyRefusal {
            reason: PolicyFailureReason::InvalidExecutionPlan,
            message: "match policy contains an invalid query plan",
        });
    };
    for kind in row_kinds {
        match kind {
            QueryValueKind::Pair => return Err(MatchPolicyRefusal {
                reason: PolicyFailureReason::InvalidExecutionPlan,
                message: "join is not yet supported in policy rules (Ref #13942)",
            }),
            QueryValueKind::ReceiverAnalysis
            | QueryValueKind::MemberTargetAnalysis
            | QueryValueKind::ReceiverOutcome
            | QueryValueKind::ReceiverEvidence
            | QueryValueKind::CallResult
            | QueryValueKind::ResultSubjectUse
            | QueryValueKind::CallArgumentGroup
            | QueryValueKind::CallArgument
            | QueryValueKind::CallBinding
            | QueryValueKind::CallEffect
            | QueryValueKind::CallResultContract
            | QueryValueKind::CallResultObligation
            | QueryValueKind::ResultContractUse
            | QueryValueKind::ResultContractFailureUse
            | QueryValueKind::NilnessOperation
            | QueryValueKind::SwitchCoverage
            | QueryValueKind::AssignmentRelation
            | QueryValueKind::ContractCase
            | QueryValueKind::GuardedPath
            | QueryValueKind::LoopRelation
            | QueryValueKind::StatementReachability
            | QueryValueKind::PendingCleanupFlow
            | QueryValueKind::ClassSetRow
            | QueryValueKind::AbsentMemberFinding
            | QueryValueKind::AbsentMemberWitness
            | QueryValueKind::DetachedTaskTransfer
            | QueryValueKind::ProcedureEffect
            | QueryValueKind::LiteralOccurrence
            | QueryValueKind::DecoratedParameter
            | QueryValueKind::CallableApplicability
            | QueryValueKind::OverloadSelection
            | QueryValueKind::MemberSelection
            | QueryValueKind::CandidateHop
            | QueryValueKind::DispatchOutcome
            | QueryValueKind::MemberFamily
            | QueryValueKind::MemberFamilyEdge
            | QueryValueKind::StateEvent
            | QueryValueKind::BindingInitializerCall
            | QueryValueKind::FieldWrite
            | QueryValueKind::FieldRead
            | QueryValueKind::FlowRelation
            | QueryValueKind::ControlRelation
            | QueryValueKind::BranchRelation
            | QueryValueKind::FailureHandlerState
            | QueryValueKind::Guard
            | QueryValueKind::LockHeld
            | QueryValueKind::SourceSet
            | QueryValueKind::BuildTarget
            | QueryValueKind::FileTargetOwnership
            | QueryValueKind::TopologyEdge
            | QueryValueKind::BuildConfiguration
            | QueryValueKind::RewritePath
            | QueryValueKind::Procedure
            | QueryValueKind::ProgramPoint
            | QueryValueKind::ControlEdge
            | QueryValueKind::TypestateFinding
            | QueryValueKind::TypestateWitness
            | QueryValueKind::FlowEndpoint
            | QueryValueKind::FlowWitness
            | QueryValueKind::PointsToCandidate
            // A value transfer is an analysis row with an open prefix, not an
            // exact finding anchor, and policy has no proof model for it.
            | QueryValueKind::ValueTransfer
            | QueryValueKind::TaintFinding => {
            return Err(MatchPolicyRefusal {
                reason: PolicyFailureReason::InvalidExecutionPlan,
                message: "analysis-only query values are not positive match-policy terminal domains",
            });
        }
            QueryValueKind::Directive
            | QueryValueKind::StructuralMatch
            | QueryValueKind::Declaration
            | QueryValueKind::ReferenceSite
            | QueryValueKind::CallSite
            | QueryValueKind::ExpressionSite
            | QueryValueKind::JsxAttributeValue
            | QueryValueKind::FieldWriteValue
            | QueryValueKind::KeyedReadValue
            | QueryValueKind::Occurrence
            | QueryValueKind::PythonRuleFact
            | QueryValueKind::PythonHierarchyFact
            | QueryValueKind::RustMarkerImpl
            | QueryValueKind::RustPointerFinding
            // A binding and a resolution candidate are both exact facts about
            // one source position, so a match policy listing suspicious
            // bindings or candidate selections is a legitimate thing to
            // author -- the #1473 occurrence precedent applied unchanged. A
            // lexical scope is likewise a node with a span.
            | QueryValueKind::LexicalScope
            | QueryValueKind::Binding
            | QueryValueKind::ResolutionCandidate
            // Materialization rows are exact per-position (or, for a
            // declaration state without a stated range, per-file) records of
            // what one producer derived (#1476), so the same reasoning
            // admits them.
            | QueryValueKind::GenerationSite
            | QueryValueKind::Export
            | QueryValueKind::DeclarationState
            | QueryValueKind::CallShape
            | QueryValueKind::DispatchTarget
            | QueryValueKind::CallableMetrics
            | QueryValueKind::CallableSignature
            | QueryValueKind::SignatureParameter
            // These result domains become findings only for rows carrying an
            // exact source range and matching detailed source evidence.
            // An unanchored row leaves the run incomplete in candidate
            // adaptation.
            // An authored configuration fact is an exact parser record at
            // one document position (#3277); whether the ingested documents
            // are whole is the query's diagnostics' business, the #1476
            // argument.
            | QueryValueKind::DependencyEvidence
            | QueryValueKind::ConfigurationFact
            // A cross-domain row is an exact record of one structurally
            // proven pair, or of one contributing row of a satisfied
            // requirement (#3284). Its anchors are exact positions, and
            // whether either input was whole is the query's diagnostics'
            // business, the same #1476 argument.
            | QueryValueKind::CrossDomain
            // A reference edge is likewise an exact record of what one
            // producer derived at one site; set-level completeness is the
            // query's diagnostics' business (#1479).
            | QueryValueKind::ReferenceEdge
            // A qualified path and its segments are parser facts about exact
            // token chains, the same argument again (#1475).
            | QueryValueKind::QualifiedPath
            | QueryValueKind::PathSegment
            | QueryValueKind::CppExpression
            | QueryValueKind::File => {}
        }
    }

    // Author-controlled presentation/truncation settings are not policy
    // semantics. The host budget alone bounds findings and full detail is
    // required for exact locations.
    let mut executable = query.clone();
    executable.result_detail = CodeQueryResultDetail::Full;
    executable.limit = budget.max_findings();
    Ok(executable)
}

/// Execute one match policy's query over the whole workspace and adapt it.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn evaluate_match_query_candidates(
    policy_id: &PolicyId,
    completion_on_depth_bound_reached: bool,
    flow_state: impl Into<
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    > + Clone,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
) -> EvaluatedMatchPolicy {
    let flow_state = flow_state.into();
    evaluate_match_query_candidates_in_scope(
        policy_id,
        completion_on_depth_bound_reached,
        &flow_state,
        analyzer,
        workspace,
        query,
        budget,
        cancellation,
        CodeQueryExecutionScope::whole_workspace()
            .with_execution_memory_budget(policy_memory_budget(budget.max_pipeline_bytes()))
            .with_refusal_subject_limit(Some(budget.max_related_locations_per_finding())),
    )
}

#[allow(clippy::too_many_arguments)]
fn evaluate_match_query_candidates_in_scope(
    policy_id: &PolicyId,
    completion_on_depth_bound_reached: bool,
    flow_state: impl Into<
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    > + Clone,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &brokk_bifrost_rql_api::query::CodeQuery,
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> EvaluatedMatchPolicy {
    match execute_match_query_unit_in_scope(
        completion_on_depth_bound_reached,
        flow_state,
        analyzer,
        workspace,
        query,
        budget,
        cancellation,
        execution_scope,
    ) {
        Ok((executable, unit)) => adapt_match_query_unit(
            policy_id,
            completion_on_depth_bound_reached,
            &executable,
            unit,
            budget,
        ),
        Err(refusal) => refusal.into_run(budget),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_match_query_unit_in_scope(
    completion_on_depth_bound_reached: bool,
    flow_state: impl Into<
        brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    >,
    analyzer: &dyn IAnalyzer,
    workspace: Option<&WorkspaceAnalyzer>,
    query: &CodeQuery,
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
    execution_scope: CodeQueryExecutionScope<'_>,
) -> Result<(CodeQuery, UnitExecutionResult), MatchPolicyRefusal> {
    let executable = executable_match_query(query, budget)?;
    let execution_scope = execution_scope
        .with_refusal_subject_limit(Some(budget.max_related_locations_per_finding()))
        .with_depth_bound_status(completion_on_depth_bound_reached);
    // Policy batches reuse the snapshot index across selectors.
    let unit = execute_code_query_unit_only_in_scope(
        analyzer,
        flow_state,
        workspace,
        &executable,
        budget.query_limits(),
        cancellation,
        execution_scope,
    );
    Ok((executable, unit))
}

fn adapt_match_query_unit(
    policy_id: &PolicyId,
    completion_on_depth_bound_reached: bool,
    executable: &CodeQuery,
    mut unit: UnitExecutionResult,
    budget: &PolicyBudget,
) -> EvaluatedMatchPolicy {
    CodeQueryDiagnostic::strip_step_attribution(&mut unit.diagnostics);
    assert_depth_status_key_invariant(
        executable,
        completion_on_depth_bound_reached,
        unit.depth_bound_status,
    );
    let (items, evidence) = unit
        .rows
        .into_iter()
        .map(|row| (row.item, row.evidence))
        .unzip();
    adapt_match_execution(
        policy_id,
        executable,
        &unit.gap_receipt,
        &unit.gap_sites,
        binding_output_class(&executable.plan),
        completion_on_depth_bound_reached,
        unit.depth_bound_status,
        // One adapter serves the whole run and the unit path: the whole run's
        // rendered rows are projected into exactly the product a unit
        // publishes before adaptation, so no finding can differ by which path
        // produced it.
        items,
        evidence,
        &unit.diagnostics,
        unit.completion,
        unit.work,
        unit.budgeted_work.candidate_sites,
        budget,
    )
}

pub(super) fn completion_with_query_sites(
    incomplete_reasons: Vec<PolicyIncompleteReason>,
    scope: InconclusiveScope,
    source_sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        CodeQueryDiagnosticCode,
    >,
) -> PolicyRunCompletion {
    let sites = source_sites.map_groups(|code| {
        let reason = incomplete_reason_for_code(code);
        incomplete_reasons.contains(&reason).then_some(reason)
    });
    completion_with_policy_sites(incomplete_reasons, scope, sites)
}

pub(crate) fn completion_with_policy_sites(
    incomplete_reasons: Vec<PolicyIncompleteReason>,
    scope: InconclusiveScope,
    mut sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        PolicyIncompleteReason,
    >,
) -> PolicyRunCompletion {
    for reason in &incomplete_reasons {
        if sites.group_observations(reason) == 0 {
            sites.record(
                *reason,
                Some(brokk_bifrost_rql_api::structural::results::GapSite::run(
                    reason.fallback_gap_cause(),
                )),
            );
        }
    }
    let (items, omitted) =
        sites.select(brokk_bifrost_rql_api::structural::results::GAP_SITE_ITEM_CAP);
    let items = items
        .into_iter()
        .map(|item| match item.site {
            brokk_bifrost_rql_api::structural::results::GapSite::Run { cause } => {
                brokk_bifrost_policy_api::PolicyGapSite::Run {
                    reason: item.group,
                    cause,
                    occurrences: item.occurrences,
                }
            }
            brokk_bifrost_rql_api::structural::results::GapSite::Site {
                file,
                location,
                cause,
            } => brokk_bifrost_policy_api::PolicyGapSite::Site {
                reason: item.group,
                file: file.as_str().to_owned(),
                location: location.map(|location| brokk_bifrost_policy_api::PolicyGapLocation {
                    callable: location.callable,
                    start_line: location.start_line.map(u64::from),
                    end_line: location.end_line.map(u64::from),
                }),
                cause,
                occurrences: item.occurrences,
            },
        })
        .collect();
    let fallback = PolicyRunCompletion::Inconclusive {
        reasons: incomplete_reasons.clone(),
        scope: scope.clone(),
        gap_sites: None,
    };
    match PolicyRunCompletion::inconclusive_with_gap_sites(
        incomplete_reasons,
        scope,
        items,
        omitted,
    ) {
        Ok(completion) => completion,
        Err(error) => {
            debug_assert!(false, "constructed gap sites must be canonical: {error}");
            fallback
        }
    }
}

// The product key owns the consumer distinction; absence is never reinterpreted.
fn assert_depth_status_key_invariant(
    query: &CodeQuery,
    depth_opt_in: bool,
    status: Option<DepthBoundStatus>,
) {
    debug_assert!(
        !depth_opt_in
            || !brokk_bifrost_rql_api::structural::search::query_plan_has_bounded_call_step(
                &query.plan
            )
            || status.is_some(),
        "depth opt-in belongs to policy-unit and SubjectQueryBatch keys; a bounded opt-in product carries status"
    );
}

/// Turn one execution's rendered rows into the policy's match candidates.
///
/// Both paths end here: a whole execution's rows and a merge of per-unit rows
/// are the same vector by construction, so everything that decides a finding's
/// identity, ordinal, completeness and the run's completion is computed once,
/// in one place, from that vector.
#[allow(clippy::too_many_arguments)]
fn adapt_match_execution(
    policy_id: &PolicyId,
    query: &CodeQuery,
    gap_receipt: &GapReceipt,
    source_sites: &brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        CodeQueryDiagnosticCode,
    >,
    binding_output: BindingOutputClass,
    completion_on_depth_bound_reached: bool,
    depth_bound_status: Option<DepthBoundStatus>,
    rows: Vec<UnitRowItem>,
    evidence: Vec<UnitRowEvidence>,
    query_diagnostics: &[CodeQueryDiagnostic],
    query_completion: CodeQueryCompletion,
    work: CodeQueryExecutionWork,
    candidate_sites: Option<u64>,
    budget: &PolicyBudget,
) -> EvaluatedMatchPolicy {
    let mut incomplete_reasons = incomplete_reasons(&query_completion);
    let mut producer_sites =
        brokk_bifrost_rql_api::structural::results::GapSiteAccumulator::default();
    let mut failure_reasons = failure_reasons(&query_completion);
    // The receipt remains authoritative even if diagnostic presentation lost
    // every cause. Never let an incomplete ledger become a complete answer.
    if matches!(gap_receipt, GapReceipt::Gap(_))
        && incomplete_reasons.is_empty()
        && failure_reasons.is_empty()
    {
        incomplete_reasons.push(PolicyIncompleteReason::PartialDiscovery);
    }
    let result_limit_reached = query_diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached);

    let adapted_diagnostics = adapt_query_diagnostics(
        query_diagnostics,
        budget.max_diagnostics(),
        budget.max_related_locations_per_finding(),
    );
    let mut diagnostics = adapted_diagnostics.diagnostics;
    let mut diagnostics_truncated = adapted_diagnostics.truncated;
    if adapted_diagnostics.adaptation_failed {
        failure_reasons.push(PolicyFailureReason::InternalInvariant);
    }

    let adapted_candidates =
        adapt_match_candidates(policy_id, binding_output, rows, evidence, query_diagnostics);
    // A candidate, projection or finding-retention gap has no row-file proof.
    let mut only_query_gaps = !matches!(
        query_completion,
        CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
    ) && adapted_candidates.incomplete_reasons.is_empty()
        && adapted_candidates.omitted_findings_lower_bound == 0
        && !adapted_candidates.conversion_failed;
    incomplete_reasons.extend(adapted_candidates.incomplete_reasons.iter().copied());
    let mut candidates = adapted_candidates.candidates;
    if matches!(query_completion, CodeQueryCompletion::ProvenSubset { .. }) {
        for candidate in &mut candidates {
            candidate.completeness = finding_completeness_with_declared_non_exhaustiveness(
                std::mem::replace(&mut candidate.completeness, FindingCompleteness::Complete),
            );
        }
    }
    for candidate in &candidates {
        if matches!(candidate.evidence.anchor(), MatchFindingAnchor::Weak(_)) {
            only_query_gaps = false;
            incomplete_reasons.push(PolicyIncompleteReason::StableAnchorUnavailable);
            let lines = candidate.location.region().and_then(|region| {
                let start = u32::try_from(region.start_line()).ok()?;
                let end = if region.end_column() == 1 && region.end_line() > region.start_line() {
                    region.end_line() - 1
                } else {
                    region.end_line()
                };
                Some((start, u32::try_from(end).ok()?))
            });
            let location =
                brokk_bifrost_rql_api::structural::results::GapSiteLocation::new(None, lines);
            producer_sites.record(
                PolicyIncompleteReason::StableAnchorUnavailable,
                brokk_bifrost_rql_api::structural::results::GapSite::site(
                    candidate.evidence.anchor().path().clone(),
                    location,
                    "A finding lacks an exact stable source anchor.",
                ),
            );
        }
    }

    if incomplete_reasons.contains(&PolicyIncompleteReason::StableAnchorUnavailable) {
        if let Ok(diagnostic) = PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::StableAnchorUnavailable,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            "one or more match findings lack an exact stable source anchor",
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        ) {
            diagnostics_truncated |= insert_policy_diagnostic_bounded(
                &mut diagnostics,
                diagnostic,
                budget.max_diagnostics(),
            );
        } else {
            failure_reasons.push(PolicyFailureReason::InternalInvariant);
        }
    }
    if adapted_candidates.conversion_failed {
        failure_reasons.push(PolicyFailureReason::InternalInvariant);
        diagnostics_truncated |= insert_policy_diagnostic_bounded(
            &mut diagnostics,
            internal_failure_diagnostic(adapted_candidates.failure_detail.as_deref().unwrap_or(
                "a detailed query row could not be projected into validated policy evidence",
            )),
            budget.max_diagnostics(),
        );
    }

    // A real query or adaptation refusal is already the decisive cause. The
    // declared depth rule adds incompleteness only to an otherwise complete
    // run; it never relabels truncation or failure as an intentional bound.
    if incomplete_reasons.is_empty()
        && failure_reasons.is_empty()
        && completion_on_depth_bound_reached
        && matches!(
            depth_bound_status,
            Some(DepthBoundStatus::Reached | DepthBoundStatus::Unknown)
        )
    {
        only_query_gaps = false;
        incomplete_reasons.push(PolicyIncompleteReason::DepthBoundReached);
    }
    incomplete_reasons.sort();
    incomplete_reasons.dedup();
    failure_reasons.sort();
    failure_reasons.dedup();
    let mut adaptation_diagnostic_refused = false;
    if !failure_reasons.is_empty() {
        diagnostics.retain_failed_run_diagnostics();
        if adapted_diagnostics.adaptation_failed {
            adaptation_diagnostic_refused = retain_adaptation_failure(
                &mut diagnostics,
                budget.max_diagnostics(),
                adapted_diagnostics
                    .failure_detail
                    .as_deref()
                    .expect("adapter failure has detail"),
            );
        }
    }
    diagnostics_truncated |= adaptation_diagnostic_refused;
    let completion = if !failure_reasons.is_empty() {
        PolicyRunCompletion::failed(failure_reasons)
            .expect("failure reasons are known to be non-empty and bounded")
    } else if !incomplete_reasons.is_empty() {
        let scope = if only_query_gaps {
            crate::anchor_domain::withheld_finding_anchor_files(
                &crate::anchor_domain::CompiledAnchorPlan::Match(query),
                gap_receipt,
            )
            .map_or(InconclusiveScope::Run, |paths| {
                InconclusiveScope::of_files(paths.paths().iter())
            })
        } else {
            InconclusiveScope::Run
        };
        producer_sites.merge(source_sites.clone().map_groups(|code| {
            let reason = incomplete_reason_for_code(code);
            incomplete_reasons.contains(&reason).then_some(reason)
        }));
        completion_with_policy_sites(incomplete_reasons, scope, producer_sites)
    } else if let CodeQueryCompletion::ProvenSubset { codes } = query_completion {
        PolicyRunCompletion::proven_subset(codes)
            .expect("the detailed query declared at least one non-exhaustive omission")
    } else {
        PolicyRunCompletion::Complete
    };
    let mut completion = completion;
    if diagnostics_truncated {
        completion.reflect_truncated_diagnostics(&diagnostics);
    }
    // Report-only: how many sites the pattern's anchor selected before any
    // filter ran. An unmeasured count (a cancelled execution, or units whose
    // product predates the counter) publishes no metric rather than a zero.
    let candidate_metrics = candidate_sites
        .map(|count| {
            PolicyWorkMetric::try_new(MATCH_CANDIDATE_SITES_METRIC, PolicyWorkUnit::Count, count)
                .expect("the match candidate metric is a valid namespaced name")
        })
        .into_iter()
        .collect();
    let mut work = work_report_with_metrics(
        work,
        candidates.len(),
        u64::from(result_limit_reached)
            .saturating_add(adapted_candidates.omitted_findings_lower_bound),
        candidate_metrics,
    );
    work = work.with_budget_refusals(&adapted_diagnostics.budget_refusals);
    if adaptation_diagnostic_refused {
        work.record_budget_refusal("policy/diagnostics");
    }
    if result_limit_reached {
        work.record_budget_refusal("policy/findings");
    }
    EvaluatedMatchPolicy {
        candidates,
        completion,
        diagnostics,
        diagnostics_truncated,
        work,
    }
}

#[derive(Debug)]
struct AdaptedQueryDiagnostics {
    budget_refusals: Vec<String>,
    diagnostics: PolicyDiagnostics,
    truncated: bool,
    adaptation_failed: bool,
    failure_detail: Option<String>,
    result_limit_reached: bool,
}

fn adapt_query_diagnostics(
    query_diagnostics: &[CodeQueryDiagnostic],
    max_diagnostics: usize,
    max_related: usize,
) -> AdaptedQueryDiagnostics {
    let mut diagnostics = PolicyDiagnostics::new();
    let mut budget_refusals = Vec::<String>::new();
    let mut truncated = false;
    let mut adaptation_failed = false;
    let mut failure_detail = None;
    let mut refusal_groups: Vec<(
        PolicyDiagnostic,
        Vec<brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource>,
        bool,
        String,
    )> = Vec::new();
    // A query diagnostic is one occurrence however many seed units raised
    // it: each unit of a sliced run repeats a diagnostic that the whole run
    // raises once (#21077). Only the public identity and incompleteness are
    // read below, and a unit product persists both, so fresh, replayed and
    // whole runs count alike.
    let mut raised = HashMap::<&CodeQueryDiagnostic, Vec<_>>::new();
    for original in query_diagnostics {
        let causes = raised.entry(original).or_default();
        if causes.contains(&&original.incompleteness) {
            continue;
        }
        causes.push(&original.incompleteness);
        // Source evidence must not split the existing selector/reason identity
        // or consume diagnostic-count or related-location admission budgets.
        let refusal = is_call_binding_refusal(original);
        let identity;
        let diagnostic = if refusal {
            identity = refusal_identity(original);
            &identity
        } else {
            original
        };
        budget_refusals.extend(
            diagnostic
                .exhausted_roots
                .iter()
                .filter(|root| root.is_budget_refusal())
                .map(|root| root.lane.clone()),
        );
        if diagnostic.related.len() > max_related {
            budget_refusals.push("policy/related_locations_per_diagnostic".to_string());
        }
        // The broad-query advisory is a measurement of the execution that
        // raised it: its message renders that execution's own scan counters,
        // and the report's `work` section already carries those numbers. It
        // advises an interactive `query_code` caller to add an anchor, which a
        // policy that audits the whole workspace by design cannot take; and
        // because only a whole execution can raise it, forwarding it would
        // make a sliced run differ from a full one both in the report's bytes
        // and at the retention boundary it feeds. The step-produced-no-rows
        // advisory is excluded for the same reason: only a whole execution
        // raises it (a seed-file unit's empty step is normal), it explains an
        // interactive query rather than the meaning of a policy's rows, and
        // forwarding it would make a sliced run differ from a full one.
        // Kind-excluded-name is likewise a whole-query interactive advisory,
        // and so is the where-pattern advisory: it reports the query's file
        // scope, not its findings.
        if matches!(
            diagnostic.code,
            CodeQueryDiagnosticCode::BroadQuery
                | CodeQueryDiagnosticCode::StepProducedNoRows
                | CodeQueryDiagnosticCode::KindExcludedName
                | CodeQueryDiagnosticCode::WherePatternMatchedNoFiles
        ) {
            continue;
        }
        if diagnostic.related.len() > max_related {
            // Dropping related locations of a retained diagnostic is
            // detail-only retention, certified like the family fold.
            truncated = true;
            diagnostics.record_detail_retention();
        }
        match adapt_query_diagnostic(diagnostic, original, max_related, &mut diagnostics) {
            Ok(diagnostic) => {
                if refusal {
                    if let Some((_, sites, omitted, _)) = refusal_groups
                        .iter_mut()
                        .find(|(key, _, _, _)| key == &diagnostic)
                    {
                        sites.extend(refusal_subjects(original));
                        *omitted |= original.has_non_utf8_refusal;
                    } else {
                        refusal_groups.push((
                            diagnostic.clone(),
                            refusal_subjects(original),
                            original.has_non_utf8_refusal,
                            original
                                .message
                                .split_once('\n')
                                .map_or(original.message.as_str().to_owned(), |(_, reason)| {
                                    reason.to_owned()
                                }),
                        ));
                    }
                }
                diagnostics.push(diagnostic);
            }
            Err(error) => {
                // Analyzer prose is not trusted to satisfy policy-report bounds. Keep
                // considering later diagnostics because the rejected entry consumes no
                // retention slot, but make its omission explicit in the run contract.
                adaptation_failed = true;
                failure_detail.get_or_insert_with(|| {
                    format!(
                        "query diagnostic {:?} adaptation failed: {error:?}",
                        diagnostic.code
                    )
                });
            }
        }
    }
    // The run keeps the set of diagnostics it raised, not the first ones it
    // raised. Producers repeat one diagnostic per site: on flask one call
    // binding message repeats hundreds of times, so capping the raw list
    // filled every retention slot with copies, reported the run as over its
    // retention budget and dropped the distinct causes that came later
    // (#6638). Deduplicating before the cap makes the retained list, and the
    // truncation, a function of the set of diagnostics alone; past the cap the
    // set folds by reason family, as the report does (#2356).
    let diagnostic_cap_refused =
        normalize_policy_diagnostics_bounded(&mut diagnostics, max_diagnostics);
    if diagnostic_cap_refused {
        budget_refusals.push("policy/diagnostics".to_string());
    }
    truncated |= diagnostic_cap_refused;
    // Normalize the original identities before attaching per-site evidence.
    // Thus the same families fit (or refuse) exactly the same count budget.
    for index in 0..diagnostics.len() {
        let retained = diagnostics[index].clone();
        let mut sites = Vec::new();
        let mut omitted = false;
        let mut reason = None;
        for (key, subjects, count, fallback) in &refusal_groups {
            // A capped family is a summary of different causes. Its old
            // locationless representation cannot name one refusal as primary.
            if retained.same_detail(key) {
                sites.extend(subjects.iter().cloned());
                omitted |= *count;
                reason = Some(reason.map_or(fallback.clone(), |prior: String| {
                    prior.min(fallback.clone())
                }));
            }
        }
        if let Some(reason) = reason {
            diagnostics.replace(
                index,
                attach_refusal_subjects(retained, &sites, max_related, omitted, &reason),
            );
        }
    }
    budget_refusals.sort();
    budget_refusals.dedup();
    AdaptedQueryDiagnostics {
        budget_refusals,
        diagnostics,
        truncated,
        adaptation_failed,
        failure_detail,
        result_limit_reached: query_diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached),
    }
}

/// Attach call-binding subjects without changing diagnostic-count admission.
pub(crate) fn attach_refusal_subjects(
    diagnostic: PolicyDiagnostic,
    subjects: &[brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource],
    max_related: usize,
    has_non_utf8_refusal: bool,
    fallback_reason: &str,
) -> PolicyDiagnostic {
    // Other discarded evidence cannot be recovered from refusal sites alone.
    // Preserve the existing aggregate/omission knowledge instead of replacing
    // it with a count that describes only this subset of the family.
    if diagnostic.merged_distinct_details()
        || diagnostic.omitted_related_locations_lower_bound()
            != crate::RelatedLocationOmissions::Known(0)
    {
        return diagnostic;
    }
    if subjects.is_empty() && !has_non_utf8_refusal {
        return diagnostic;
    }
    let mut sites = subjects.iter().collect::<Vec<_>>();
    sites.sort_by(|a, b| {
        (
            &a.source.path,
            a.source.start_byte,
            a.source.end_byte,
            &a.label,
        )
            .cmp(&(
                &b.source.path,
                b.source.start_byte,
                b.source.end_byte,
                &b.label,
            ))
    });
    sites.dedup_by(|a, b| {
        a.source.path == b.source.path && a.source.start_byte == b.source.start_byte
    });
    let mut omissions = crate::finding::CallBindingRefusalOmissions {
        has_non_utf8_refusal,
        ..Default::default()
    };
    let mut primary = None;
    let mut related = Vec::new();
    let mut reason = sites
        .first()
        .map_or(fallback_reason, |site| site.label.as_str());
    for site in sites {
        let source = &site.source;
        let Ok(path) = WorkspaceRelativePath::new(&source.path) else {
            omissions.unrepresentable_path += 1;
            continue;
        };
        let Ok(location) =
            policy_span_location(path, &(source.start_byte..source.end_byte), source.range)
        else {
            omissions.unrepresentable_path += 1;
            continue;
        };
        if primary.is_none() {
            primary = Some(location);
            reason = &site.label;
        } else if related.len() < max_related
            && let Ok(value) = RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Evidence,
                location,
                Vec::new(),
            )
            .and_then(|value| {
                value.with_label(crate::finding::bounded_report_prose(site.label.clone()))
            })
        {
            related.push(value);
        } else {
            omissions.bound_trimmed += 1;
        }
    }
    diagnostic.with_refusal_subjects(primary, related, omissions, reason)
}

pub(crate) fn is_call_binding_refusal(diagnostic: &CodeQueryDiagnostic) -> bool {
    matches!(
        diagnostic.code,
        CodeQueryDiagnosticCode::SemanticAnalysisPartial
            | CodeQueryDiagnosticCode::CallBindingDispatchPartial
    ) && (diagnostic.message.contains("\ncall-binding refusal:")
        || diagnostic
            .related
            .first()
            .is_some_and(|site| site.label.starts_with("call-binding refusal:")))
}

pub(crate) fn refusal_identity(diagnostic: &CodeQueryDiagnostic) -> CodeQueryDiagnostic {
    let mut identity = diagnostic.clone();
    identity.source = None;
    identity.related.clear();
    identity.has_non_utf8_refusal = false;
    identity.refusal_sites.clear();
    identity.step_index = None;
    identity.step_op = None;
    identity.no_rows_reason = None;
    identity.cause_codes.clear();
    if let Some((base, _)) = identity.message.split_once("\ncall-binding refusal:") {
        identity.message = identity.message.prefix(base.len());
    }
    identity
}

pub(crate) fn refusal_subjects(
    diagnostic: &CodeQueryDiagnostic,
) -> Vec<brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource> {
    let mut sites = diagnostic.related.clone();
    if let Some((_, reason)) = diagnostic.message.split_once('\n')
        && reason.starts_with("call-binding refusal:")
        && let Some(source) = diagnostic.source.as_ref()
    {
        sites.push(
            brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource {
                source: source.clone(),
                label: reason.to_owned(),
            },
        );
    }
    sites
}

/// Return whether retaining the failure refused the diagnostic-count budget.
fn retain_adaptation_failure(
    diagnostics: &mut PolicyDiagnostics,
    max_diagnostics: usize,
    detail: &str,
) -> bool {
    let diagnostic = internal_failure_diagnostic(detail);
    diagnostics.record_diagnostic(&diagnostic);
    if max_diagnostics > 0 {
        let refused = diagnostics.len() == max_diagnostics;
        if refused {
            diagnostics.pop();
        }
        diagnostics.push(diagnostic);
        refused
    } else {
        diagnostics.record_omitted_severity(diagnostic.severity());
        true
    }
}

#[derive(Debug)]
struct AdaptedMatchCandidates {
    candidates: Vec<EvaluatedMatchCandidate>,
    conversion_failed: bool,
    failure_detail: Option<String>,
    omitted_findings_lower_bound: u64,
    incomplete_reasons: Vec<PolicyIncompleteReason>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindingOutputClass {
    DirectOnly,
    BindingOfOnly,
    Mixed,
}

/// The compiled selector, not optional row provenance, states whether output
/// rows can be answers to `binding-of`. Set subtraction and intersection keep
/// left-hand rows; union can publish either branch.
fn binding_output_class(plan: &CodeQueryPlan) -> BindingOutputClass {
    use brokk_bifrost_rql_api::query::SetOperator;
    let mut origins = match &plan.source {
        CodeQueryPlanSource::Set { op, branches } => {
            let mut branches = branches.iter();
            let first = branches
                .next()
                .map(binding_output_class)
                .unwrap_or(BindingOutputClass::Mixed);
            if *op == SetOperator::Union {
                branches.fold(first, |left, branch| {
                    match (left, binding_output_class(branch)) {
                        (BindingOutputClass::DirectOnly, BindingOutputClass::DirectOnly) => {
                            BindingOutputClass::DirectOnly
                        }
                        (BindingOutputClass::BindingOfOnly, BindingOutputClass::BindingOfOnly) => {
                            BindingOutputClass::BindingOfOnly
                        }
                        _ => BindingOutputClass::Mixed,
                    }
                })
            } else {
                first
            }
        }
        CodeQueryPlanSource::Correlate(correlation) => binding_output_class(&correlation.code),
        CodeQueryPlanSource::RequireBoth(requirement) => {
            let code = binding_output_class(&requirement.code);
            let config = binding_output_class(&requirement.configuration);
            if code == config {
                code
            } else {
                BindingOutputClass::Mixed
            }
        }
        _ => BindingOutputClass::DirectOnly,
    };
    for step in &plan.steps {
        if matches!(step, QueryStep::BindingOf(_)) {
            origins = BindingOutputClass::BindingOfOnly;
        } else if origins == BindingOutputClass::BindingOfOnly
            && !matches!(
                step,
                QueryStep::Filter(_)
                    | QueryStep::Project(_)
                    | QueryStep::CaptureAnchor(_)
                    | QueryStep::IdenticalCaptures { .. }
            )
        {
            // A later row-producing step can discard the binding-of origin.
            origins = BindingOutputClass::Mixed;
        }
    }
    origins
}

fn adapt_match_candidates(
    policy_id: &PolicyId,
    binding_output: BindingOutputClass,
    rows: Vec<UnitRowItem>,
    evidence: Vec<UnitRowEvidence>,
    query_diagnostics: &[CodeQueryDiagnostic],
) -> AdaptedMatchCandidates {
    let result_count = rows.len();
    let evidence_count = evidence.len();
    let paired_count = result_count.min(evidence_count);
    let mut conversion_failed = result_count != evidence_count;
    let mut failure_detail = (result_count != evidence_count).then(|| {
        format!("query row/evidence count mismatch: rows={result_count}, evidence={evidence_count}")
    });
    let mut omitted_findings_lower_bound =
        u64::try_from(result_count.saturating_sub(paired_count)).unwrap_or(u64::MAX);
    let mut incomplete_reasons = Vec::new();
    let mut ordinals: HashMap<StrongOrdinalKey, u32> = HashMap::new();
    let mut weak_ordinals: HashMap<[u8; 32], u32> = HashMap::new();
    let mut candidates = Vec::with_capacity(paired_count);
    // Several source tokens may declare one logical binding (Rust or-patterns).
    // A match policy reports a directly selected binding once, at its first
    // source-byte token. The compiled selector decides whether binding-of
    // can publish output rows; provenance is optional and only refines a
    // mixed selector when complete. Projection cannot change this decision.
    let directly_selected = |item: &UnitRowItem, evidence: &UnitRowEvidence| match binding_output {
        BindingOutputClass::DirectOnly => true,
        BindingOutputClass::BindingOfOnly => false,
        BindingOutputClass::Mixed => {
            !item.provenance_truncated
                && !evidence.provenance.is_empty()
                && item.provenance.len() == evidence.provenance.len()
                && !evidence
                    .provenance
                    .iter()
                    .any(|trace| trace.steps.iter().any(|step| step.op == "binding-of"))
        }
    };
    let mut first_binding_row = HashMap::new();
    for (index, (item, row_evidence)) in rows.iter().zip(&evidence).enumerate() {
        if !directly_selected(item, row_evidence) {
            continue;
        }
        if let (
            Some(UnitRowItemTerminal::Binding { id, .. }),
            DetailedCodeQueryDomain::Binding,
            DetailedCodeQueryKey::Binding {
                id: evidence_id, ..
            },
            Some(span),
        ) = (
            item.terminal.as_ref(),
            row_evidence.domain,
            &row_evidence.key,
            row_evidence.byte_span.as_ref(),
        ) && id.as_ref() == evidence_id
        {
            let key = (row_evidence.rel_path.clone(), id.clone());
            let first = first_binding_row.entry(key).or_insert((span.start, index));
            if span.start < first.0 {
                *first = (span.start, index);
            }
        }
    }
    for (index, (item, evidence)) in rows.into_iter().zip(evidence).enumerate() {
        let duplicate_direct_binding = if let (
            Some(UnitRowItemTerminal::Binding { id, .. }),
            DetailedCodeQueryDomain::Binding,
            DetailedCodeQueryKey::Binding {
                id: evidence_id, ..
            },
            Some(_),
        ) = (
            item.terminal.as_ref(),
            evidence.domain,
            &evidence.key,
            evidence.byte_span.as_ref(),
        ) && id.as_ref() == evidence_id
            && directly_selected(&item, &evidence)
            && first_binding_row
                .get(&(evidence.rel_path.clone(), id.clone()))
                .is_some_and(|(_, first_index)| *first_index != index)
        {
            true
        } else {
            false
        };
        if match_domain(evidence.domain).is_none()
            && !source_backed_analysis_terminal(&item, &evidence)
        {
            omitted_findings_lower_bound = omitted_findings_lower_bound.saturating_add(1);
            if analysis_terminal_pair_is_consistent(&item, &evidence) {
                incomplete_reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
            } else {
                conversion_failed = true;
                failure_detail.get_or_insert_with(|| {
                    format!("inconsistent analysis terminal: item={item:?}, evidence={evidence:?}")
                });
            }
            continue;
        }
        if evidence.domain == DetailedCodeQueryDomain::PythonHierarchyFact
            && !matches!(&item.terminal, Some(UnitRowItemTerminal::PythonHierarchyFact { coverage, .. }) if coverage == "complete")
        {
            incomplete_reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
            continue;
        }
        if duplicate_direct_binding {
            if validate_duplicate_binding_row(item, evidence).is_err() {
                conversion_failed = true;
                failure_detail.get_or_insert_with(|| {
                    "query row projection failed for duplicate binding".to_string()
                });
                omitted_findings_lower_bound = omitted_findings_lower_bound.saturating_add(1);
            }
            continue;
        }
        match adapt_match_candidate(
            policy_id,
            item,
            evidence,
            query_diagnostics,
            &mut ordinals,
            &mut weak_ordinals,
        ) {
            Ok(candidate) => candidates.push(candidate),
            Err(()) => {
                conversion_failed = true;
                failure_detail.get_or_insert_with(|| {
                    "query row projection failed in adapt_match_candidate".to_string()
                });
                omitted_findings_lower_bound = omitted_findings_lower_bound.saturating_add(1);
            }
        }
    }
    AdaptedMatchCandidates {
        candidates,
        conversion_failed,
        failure_detail,
        omitted_findings_lower_bound,
        incomplete_reasons,
    }
}

// A discarded alternative still has to agree with its detailed evidence.
// Validate without allocating a finding anchor: duplicate alternatives must
// never advance the strong or weak ordinal of a later finding.
fn validate_duplicate_binding_row(item: UnitRowItem, evidence: UnitRowEvidence) -> Result<(), ()> {
    validate_directive_evidence(&item, &evidence)?;
    let path = workspace_relative_path(&evidence.rel_path)?;
    let (location, _, _) =
        terminal_presentation(&item, evidence.domain, &path, evidence.byte_span.as_ref())?;
    adapt_terminal_result(
        &item,
        evidence.domain,
        &evidence.key,
        &evidence.identities,
        &path,
        &location,
    )?;
    if item.provenance.len() != evidence.provenance.len() {
        return Err(());
    }
    for (item_trace, evidence_trace) in item.provenance.into_iter().zip(evidence.provenance) {
        adapt_provenance(item_trace, evidence_trace)?;
    }
    Ok(())
}

// Directive terminals retain their native identity and scope even if the query
// projects or renames display fields. Missing or inconsistent detailed evidence
// is an invariant failure, not a weak source anchor.
fn validate_directive_evidence(item: &UnitRowItem, evidence: &UnitRowEvidence) -> Result<(), ()> {
    if item.domain == DetailedCodeQueryDomain::Directive
        || evidence.domain == DetailedCodeQueryDomain::Directive
    {
        match (&item.terminal, &evidence.key) {
            (
                Some(UnitRowItemTerminal::Directive { id, .. }),
                DetailedCodeQueryKey::Directive { id: detailed_id },
            ) if item.domain == evidence.domain
                && id.as_ref() == detailed_id
                && evidence.source_slice_sha256.is_some()
                && brokk_bifrost_rql_api::structural::search::unit_rows::parse_directive_row_id(id)
                    .zip(evidence.byte_span.as_ref())
                    .is_some_and(|(parsed, span)| {
                        parsed.path == evidence.rel_path.as_ref()
                            && parsed.start == span.start
                            && parsed.end == span.end
                    }) => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

fn has_modeled_python_ancestry(evidence: &UnitRowEvidence) -> bool {
    fn modeled(key: &DetailedCodeQueryKey) -> bool {
        matches!(key, DetailedCodeQueryKey::PythonHierarchyFact { ancestry_basis, .. } if !ancestry_basis.claims.is_empty())
    }
    modeled(&evidence.key)
        || evidence.provenance.iter().any(|trace| {
            modeled(&trace.seed.key)
                || trace.steps.iter().any(|step| {
                    modeled(&step.result.key)
                        || step.via.as_ref().is_some_and(|via| modeled(&via.key))
                })
        })
}

fn adapt_match_candidate(
    policy_id: &PolicyId,
    item: UnitRowItem,
    evidence: UnitRowEvidence,
    query_diagnostics: &[CodeQueryDiagnostic],
    ordinals: &mut HashMap<StrongOrdinalKey, u32>,
    weak_ordinals: &mut HashMap<[u8; 32], u32>,
) -> Result<EvaluatedMatchCandidate, ()> {
    validate_directive_evidence(&item, &evidence)?;
    let result_domain = match_domain(evidence.domain)
        .or_else(|| {
            source_backed_analysis_terminal(&item, &evidence)
                .then_some(MatchResultDomain::StructuralMatch)
        })
        .ok_or(())?;
    let path = workspace_relative_path(&evidence.rel_path)?;
    let modeled_ancestry = has_modeled_python_ancestry(&evidence);
    let (location, mut candidate_reasons, proof) =
        terminal_presentation(&item, evidence.domain, &path, evidence.byte_span.as_ref())?;
    candidate_reasons.extend(certainty_reasons(
        query_diagnostics,
        &evidence.provenance,
        item.provenance_truncated,
    ));
    let call_path_evidence = evidence.call_path_evidence.clone();
    if let Some(paths) = &call_path_evidence
        && (!paths.validate()
            || paths.paths.iter().any(|path| {
                path.primary_root.rel_path != evidence.rel_path.as_ref()
                    || Some(&path.primary_root.byte_span) != evidence.byte_span.as_ref()
            }))
    {
        return Err(());
    }

    let owner = match evidence.stable_owner_candidate.as_ref() {
        Some(CodeQueryStableOwnerCandidate::Derived {
            derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
            ..
        }) if matches!(
            evidence.domain,
            DetailedCodeQueryDomain::RustMarkerImpl | DetailedCodeQueryDomain::RustPointerFinding
        ) =>
        {
            // These analysis facts are anchored at their exact source row. Their
            // semantic wire id is not a declaration owner; the source slice
            // hash and row ordinal provide the stable finding key.
            OwnerCandidate::Absent
        }
        Some(candidate) => {
            let identity = match candidate {
                CodeQueryStableOwnerCandidate::Declaration { namespace, id } => {
                    StableSemanticIdentity::analyzer_declaration_id(namespace, path.clone(), id)
                }
                CodeQueryStableOwnerCandidate::Derived {
                    namespace,
                    derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
                    semantic_key,
                } => StableSemanticIdentity::canonical_ast_identity(
                    namespace,
                    path.clone(),
                    semantic_key,
                ),
                CodeQueryStableOwnerCandidate::Derived {
                    derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
                    ..
                } => {
                    return Err(());
                }
            };
            match identity {
                Ok(owner) => OwnerCandidate::Accepted(owner),
                Err(_) => OwnerCandidate::Rejected,
            }
        }
        None => OwnerCandidate::Absent,
    };
    let (terminal, terminal_identity_uncertain) = adapt_terminal_result(
        &item,
        evidence.domain,
        &evidence.key,
        &evidence.identities,
        &path,
        &location,
    )?;

    let declaration_selection = declaration_selection_hash(&evidence);
    let anchor = if result_domain == MatchResultDomain::File {
        MatchFindingAnchor::strong(result_domain, path.clone(), None, None, 0).map_err(|_| ())?
    } else if let (Some(source_hash), false) = (
        evidence.source_slice_sha256.map(|slice| {
            declaration_selection.unwrap_or_else(|| SourceSliceHash::from_bytes(slice))
        }),
        matches!(owner, OwnerCandidate::Rejected)
            || (evidence.domain == DetailedCodeQueryDomain::Directive
                && matches!(owner, OwnerCandidate::Absent)
                && matches!(
                    &item.terminal,
                    Some(UnitRowItemTerminal::Directive {
                        scope: UnitRowDirectiveScope::Function,
                        ..
                    })
                )),
    ) {
        let owner = match owner {
            OwnerCandidate::Accepted(owner) => Some(owner),
            OwnerCandidate::Absent => None,
            OwnerCandidate::Rejected => unreachable!("rejected owners take the weak path"),
        };
        // A statement with an earlier byte-identical statement in its file
        // (#16432) joins that count to its source hash, counted by the
        // producer before anything is withheld. The ordinal then ranks only
        // rows that still share a basis. A count of 0 changes nothing.
        let source_hash = match evidence.source_occurrence {
            Some(occurrence) if occurrence > 0 => {
                statement_occurrence_source_hash(source_hash, occurrence)
            }
            _ => source_hash,
        };
        let ordinal_key = StrongOrdinalKey {
            domain: result_domain,
            path: path.clone(),
            owner: owner.clone(),
            source_hash,
        };
        let ordinal = ordinals.entry(ordinal_key).or_default();
        let current = *ordinal;
        *ordinal = ordinal.checked_add(1).ok_or(())?;
        MatchFindingAnchor::strong(
            result_domain,
            path.clone(),
            owner,
            Some(source_hash),
            current,
        )
        .map_err(|_| ())?
    } else {
        let digest = weak_finding_digest(&evidence, &path, declaration_selection);
        let ordinal = weak_ordinals.entry(digest).or_default();
        let current = *ordinal;
        *ordinal = ordinal.checked_add(1).ok_or(())?;
        MatchFindingAnchor::weak(
            result_domain,
            path.clone(),
            weak_finding_key(digest, current),
        )
    };

    if item.provenance.len() != evidence.provenance.len() {
        return Err(());
    }
    let mut provenance_partial = false;
    let mut provenance_identity_uncertain = terminal_identity_uncertain;
    if terminal_identity_uncertain {
        candidate_reasons.push(CertaintyReason::NameBasedResolution);
    }
    let provenance = item
        .provenance
        .into_iter()
        .zip(evidence.provenance)
        .map(|(provenance, detailed)| {
            let (provenance, partial, identity_uncertain) = adapt_provenance(provenance, detailed)?;
            provenance_partial |= partial;
            provenance_identity_uncertain |= identity_uncertain;
            Ok(provenance)
        })
        .collect::<Result<Vec<_>, ()>>()?;
    let proof = if provenance_identity_uncertain {
        candidate_reasons.push(CertaintyReason::NameBasedResolution);
        lower_proof_for_missing_identity(proof)
    } else {
        proof
    };
    let proof = if modeled_ancestry {
        let mut reasons = proof
            .reasons()
            .iter()
            .filter(|reason| !matches!(reason, ProofReason::DirectStructuralMatch))
            .cloned()
            .collect::<Vec<_>>();
        reasons.push(ProofReason::analyzer_evidence("python_modeled_runtime_c3").map_err(|_| ())?);
        ProofMetadata::try_new(proof.state(), reasons, proof.evidence_refs().to_vec())
            .map_err(|_| ())?
    } else {
        proof
    };
    candidate_reasons.sort();
    candidate_reasons.dedup();
    let certainty = if candidate_reasons.is_empty() {
        FindingCertainty::Definite
    } else {
        FindingCertainty::possible(candidate_reasons).map_err(|_| ())?
    };
    let provenance_truncated = item.provenance_truncated || provenance_partial;

    let mut finding_incomplete = Vec::new();
    if provenance_truncated {
        finding_incomplete.push(FindingIncompleteReason::QueryProvenanceTruncated);
    }
    if matches!(anchor, MatchFindingAnchor::Weak(_)) {
        finding_incomplete.push(FindingIncompleteReason::StableAnchorWeak);
    }
    if proof.state() != ProofState::Proven {
        finding_incomplete.push(FindingIncompleteReason::ProofPartial);
    }
    let completeness = if finding_incomplete.is_empty() {
        FindingCompleteness::Complete
    } else {
        FindingCompleteness::partial(finding_incomplete).map_err(|_| ())?
    };
    let related = match item.terminal.as_ref() {
        Some(UnitRowItemTerminal::RustPointerFinding { source_ranges, .. }) => source_ranges
            .iter()
            .map(|source| {
                let location = policy_span_location(
                    workspace_relative_path(&source.path)?,
                    &(source.start_byte..source.end_byte),
                    source.range,
                )?;
                RelatedPolicyLocation::try_new(
                    PolicyLocationRelationship::Source,
                    location,
                    Vec::new(),
                )
                .map_err(|_| ())
            })
            .collect::<Result<Vec<_>, ()>>()?,
        _ => Vec::new(),
    };
    let related_omissions = match item.terminal.as_ref() {
        Some(UnitRowItemTerminal::RustPointerFinding {
            source_ranges_omitted,
            ..
        }) => *source_ranges_omitted,
        _ => Default::default(),
    };
    let id = PolicyFindingId::from_match_anchor(policy_id, &anchor);
    let evidence = MatchFindingEvidence::try_new(
        result_domain,
        anchor,
        terminal,
        provenance,
        provenance_truncated,
    )
    .map_err(|_| ())?;
    Ok(EvaluatedMatchCandidate {
        call_path_evidence,
        id,
        location,
        related,
        related_omissions,
        certainty,
        completeness,
        evidence,
        proof,
    })
}

/// The workspace-relative path a projected row and its evidence agree on.
///
/// A unit product carries the normalized workspace-relative spelling rather
/// than a `ProjectFile`, because a unit produced under one workspace root is
/// adapted under another. The spelling is the same in both, which is the whole
/// reason a base unit can answer a head question.
fn workspace_relative_path(rel_path: &str) -> Result<WorkspaceRelativePath, ()> {
    WorkspaceRelativePath::try_from_path(std::path::Path::new(rel_path)).map_err(|_| ())
}

#[derive(Debug)]
enum OwnerCandidate {
    Absent,
    Accepted(StableSemanticIdentity),
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StrongOrdinalKey {
    domain: MatchResultDomain,
    path: WorkspaceRelativePath,
    owner: Option<StableSemanticIdentity>,
    source_hash: SourceSliceHash,
}

fn unit_row_label<'a>(item: &'a UnitRowItem, name: &str) -> Result<&'a str, ()> {
    match item.field(name).map_err(|_| ())? {
        Some(
            CodeQueryRowScalarRef::StableId(value)
            | CodeQueryRowScalarRef::ConstrainedEnum(value)
            | CodeQueryRowScalarRef::String(value),
        ) => Ok(value),
        _ => Err(()),
    }
}

fn unit_row_optional_label<'a>(item: &'a UnitRowItem, name: &str) -> Result<Option<&'a str>, ()> {
    match item.field(name).map_err(|_| ())? {
        None => Ok(None),
        Some(
            CodeQueryRowScalarRef::StableId(value)
            | CodeQueryRowScalarRef::ConstrainedEnum(value)
            | CodeQueryRowScalarRef::String(value),
        ) => Ok(Some(value)),
        _ => Err(()),
    }
}

fn unit_row_optional_usize(item: &UnitRowItem, name: &str) -> Result<Option<usize>, ()> {
    match item.field(name).map_err(|_| ())? {
        None => Ok(None),
        Some(CodeQueryRowScalarRef::Integer(value)) => {
            Ok(Some(usize::try_from(value).map_err(|_| ())?))
        }
        _ => Err(()),
    }
}

/// Whether an analysis-only result can stand as a policy finding on its own.
/// The row must have its own source range and paired detailed key, path, byte
/// span, and source-slice digest. Derived rows without a concrete stable source
/// position remain analysis-only and cannot create a positive match finding.
fn source_backed_analysis_terminal(item: &UnitRowItem, evidence: &UnitRowEvidence) -> bool {
    source_backed_analysis_terminal_domain(evidence.domain)
        && analysis_terminal_pair_is_consistent(item, evidence)
        && item.range.is_some()
        && evidence.byte_span.is_some()
        && evidence.source_slice_sha256.is_some()
        && matches!(
            item.terminal.as_ref(),
            Some(
                UnitRowItemTerminal::SourcePosition
                    | UnitRowItemTerminal::RustPointerFinding { .. }
            )
        )
}

fn analysis_terminal_pair_is_consistent(item: &UnitRowItem, evidence: &UnitRowEvidence) -> bool {
    item.domain == evidence.domain
        && item.path.as_ref() == evidence.rel_path.as_ref()
        && evidence.key.domain() == evidence.domain
}

fn terminal_presentation(
    item: &UnitRowItem,
    expected_domain: DetailedCodeQueryDomain,
    expected_path: &WorkspaceRelativePath,
    byte_span: Option<&std::ops::Range<usize>>,
) -> Result<(PolicySourceLocation, Vec<CertaintyReason>, ProofMetadata), ()> {
    // Source-backed analysis rows may use their own exact range as the
    // finding anchor. Rows without a concrete range are rejected by the
    // candidate adapter before their fields are read.
    let UnitRowItem {
        domain: actual_domain,
        path,
        range,
        terminal: Some(terminal),
        ..
    } = item
    else {
        return Err(());
    };
    let (certainty, proof_state, proof_reason) = match terminal {
        // The heuristic relation itself held at this exact span; what the
        // finding claims about it (a typo, say) is only possible.
        UnitRowItemTerminal::StructuralMatch { heuristic, .. } => (
            heuristic
                .iter()
                .map(|reason| CertaintyReason::MayEvidence {
                    reason: reason.to_string(),
                })
                .collect(),
            ProofState::Proven,
            ProofReason::DirectStructuralMatch,
        ),
        UnitRowItemTerminal::Declaration { .. } => (
            Vec::new(),
            ProofState::Proven,
            ProofReason::ResolvedDeclaration,
        ),
        UnitRowItemTerminal::Binding { .. } | UnitRowItemTerminal::Occurrence { .. } => (
            Vec::new(),
            ProofState::Proven,
            ProofReason::DirectStructuralMatch,
        ),
        UnitRowItemTerminal::File => (
            Vec::new(),
            ProofState::Proven,
            ProofReason::DirectStructuralMatch,
        ),
        UnitRowItemTerminal::ReferenceSite { proof, .. }
        | UnitRowItemTerminal::ReferenceEdge { proof, .. } => {
            let (certainty, state) = proof_certainty(proof);
            (certainty, state, ProofReason::ResolvedReference)
        }
        UnitRowItemTerminal::CallSite { proof, .. } => {
            let (certainty, state) = proof_certainty(proof);
            (certainty, state, ProofReason::ExactCallTarget)
        }
        UnitRowItemTerminal::ExpressionSite { .. } => (
            vec![
                CertaintyReason::analyzer_ambiguity("expression-site-proof-unavailable")
                    .map_err(|_| ())?,
            ],
            ProofState::Unproven,
            ProofReason::PartialWitness,
        ),
        UnitRowItemTerminal::DecoratedParameter {
            terminal,
            completion,
            coverage,
            ..
        } => {
            let complete = *terminal && &**completion == "complete" && &**coverage == "complete";
            (
                Vec::new(),
                if complete {
                    ProofState::Proven
                } else {
                    ProofState::Unproven
                },
                if complete {
                    ProofReason::DirectStructuralMatch
                } else {
                    ProofReason::PartialWitness
                },
            )
        }
        UnitRowItemTerminal::JsxAttributeValue {
            coverage, reason, ..
        } => {
            let certainty = if &**coverage == "complete" {
                Vec::new()
            } else {
                vec![
                    CertaintyReason::analyzer_ambiguity(
                        reason
                            .as_deref()
                            .unwrap_or("jsx-attribute-value-incomplete"),
                    )
                    .map_err(|_| ())?,
                ]
            };
            (
                certainty,
                ProofState::Proven,
                ProofReason::DirectStructuralMatch,
            )
        }
        UnitRowItemTerminal::FieldWriteValue {
            proof,
            completeness,
            coverage,
            ..
        } => {
            if &**proof != "precise" || &**completeness != "complete" || &**coverage != "exhaustive"
            {
                return Err(());
            }
            (
                Vec::new(),
                ProofState::Proven,
                ProofReason::ResolvedReference,
            )
        }
        UnitRowItemTerminal::CallResult { proof } => (
            Vec::new(),
            if &**proof == "proven" {
                ProofState::Proven
            } else {
                ProofState::Unproven
            },
            ProofReason::DirectStructuralMatch,
        ),
        UnitRowItemTerminal::CallEffect { .. } => {
            (Vec::new(), ProofState::Proven, ProofReason::ExactCallTarget)
        }
        UnitRowItemTerminal::ResultSubjectUse {
            proof,
            completeness,
            outcome,
        } => {
            let proven = &**proof == "proven" && &**outcome == "proven";
            let certainty = if &**completeness == "complete" {
                Vec::new()
            } else {
                vec![
                    CertaintyReason::analyzer_ambiguity("result-subject-use-incomplete")
                        .map_err(|_| ())?,
                ]
            };
            (
                certainty,
                if proven {
                    ProofState::Proven
                } else {
                    ProofState::Unproven
                },
                if proven {
                    ProofReason::ResolvedReference
                } else {
                    ProofReason::PartialWitness
                },
            )
        }
        UnitRowItemTerminal::GenerationSite { .. } => (
            Vec::new(),
            ProofState::Proven,
            ProofReason::DirectStructuralMatch,
        ),
        UnitRowItemTerminal::SourcePosition
            if *actual_domain == DetailedCodeQueryDomain::PythonRuleFact =>
        {
            let fact_label = |name| match item.field(name) {
                Ok(Some(
                    CodeQueryRowScalarRef::ConstrainedEnum(value)
                    | CodeQueryRowScalarRef::String(value),
                )) => Some(value),
                _ => None,
            };
            let proven = fact_label("proof") == Some("proven");
            let complete = fact_label("completeness") == Some("complete");
            let certainty = if proven && complete {
                Vec::new()
            } else {
                vec![
                    CertaintyReason::analyzer_ambiguity(
                        fact_label("reason")
                            .unwrap_or("Python rule fact proof or completeness is unavailable"),
                    )
                    .map_err(|_| ())?,
                ]
            };
            (
                certainty,
                if proven && complete {
                    ProofState::Proven
                } else {
                    ProofState::Unproven
                },
                if proven && complete {
                    ProofReason::DirectStructuralMatch
                } else {
                    ProofReason::PartialWitness
                },
            )
        }
        UnitRowItemTerminal::PythonHierarchyFact { coverage, .. } => {
            if *actual_domain != DetailedCodeQueryDomain::PythonHierarchyFact {
                return Err(());
            }
            let complete = coverage == "complete";
            let certainty = if complete {
                Vec::new()
            } else {
                vec![
                    CertaintyReason::analyzer_ambiguity("Python hierarchy outcome is incomplete")
                        .map_err(|_| ())?,
                ]
            };
            (
                certainty,
                if complete {
                    ProofState::Proven
                } else {
                    ProofState::Unproven
                },
                if complete {
                    ProofReason::DirectStructuralMatch
                } else {
                    ProofReason::PartialWitness
                },
            )
        }
        UnitRowItemTerminal::SourcePosition
            if *actual_domain == DetailedCodeQueryDomain::RustMarkerImpl =>
        {
            let fact_label = |name| match item.field(name) {
                Ok(Some(
                    CodeQueryRowScalarRef::ConstrainedEnum(value)
                    | CodeQueryRowScalarRef::String(value),
                )) => Some(value),
                _ => None,
            };
            let proven = fact_label("completeness") == Some("complete");
            let complete = fact_label("completeness") == Some("complete");
            let certainty = if proven && complete {
                Vec::new()
            } else {
                vec![
                    CertaintyReason::analyzer_ambiguity("rust_marker_impl_incomplete")
                        .map_err(|_| ())?,
                ]
            };
            (
                certainty,
                if proven && complete {
                    ProofState::Proven
                } else {
                    ProofState::Unproven
                },
                if proven && complete {
                    ProofReason::DirectStructuralMatch
                } else {
                    ProofReason::PartialWitness
                },
            )
        }
        UnitRowItemTerminal::RustPointerFinding { .. } => {
            if *actual_domain != DetailedCodeQueryDomain::RustPointerFinding {
                return Err(());
            }
            let fact_label = |name| match item.field(name) {
                Ok(Some(
                    CodeQueryRowScalarRef::ConstrainedEnum(value)
                    | CodeQueryRowScalarRef::String(value),
                )) => Some(value),
                _ => None,
            };
            let proven = fact_label("proof") == Some("proven");
            let complete = fact_label("completeness") == Some("complete");
            let certainty = if proven && complete {
                Vec::new()
            } else {
                vec![
                    CertaintyReason::analyzer_ambiguity("rust_pointer_finding_incomplete")
                        .map_err(|_| ())?,
                ]
            };
            (
                certainty,
                if proven && complete {
                    ProofState::Proven
                } else {
                    ProofState::Unproven
                },
                if proven && complete {
                    ProofReason::DirectStructuralMatch
                } else {
                    ProofReason::PartialWitness
                },
            )
        }
        // Every remaining presented family is an exact record of what one
        // producer derived at one position: its own presence is proven, and
        // whatever completeness the row states is the row's own column, not a
        // proof tier of the position.
        UnitRowItemTerminal::SourcePosition
        | UnitRowItemTerminal::Directive { .. }
        | UnitRowItemTerminal::CrossDomain { .. }
        | UnitRowItemTerminal::AbsentMemberFinding { .. } => (
            Vec::new(),
            ProofState::Proven,
            ProofReason::DirectStructuralMatch,
        ),
    };
    if *actual_domain != expected_domain || path.as_ref() != expected_path.as_str() {
        return Err(());
    }
    let location = if *actual_domain == DetailedCodeQueryDomain::File
        || (matches!(
            *actual_domain,
            DetailedCodeQueryDomain::DeclarationState | DetailedCodeQueryDomain::CrossDomain
        ) && byte_span.is_none()
            && range.is_none())
    {
        if byte_span.is_some() || range.is_some() {
            return Err(());
        }
        PolicySourceLocation::artifact(expected_path.clone())
    } else {
        let byte_span = byte_span.ok_or(())?;
        let range = range.ok_or(())?;
        policy_span_location(expected_path.clone(), byte_span, range)?
    };
    let proof =
        ProofMetadata::try_new(proof_state, vec![proof_reason], Vec::new()).map_err(|_| ())?;
    Ok((location, certainty, proof))
}

fn adapt_terminal_result(
    item: &UnitRowItem,
    expected_domain: DetailedCodeQueryDomain,
    key: &DetailedCodeQueryKey,
    identities: &UnitRowIdentities,
    expected_path: &WorkspaceRelativePath,
    location: &PolicySourceLocation,
) -> Result<(PolicyQueryResultRef, bool), ()> {
    let UnitRowItem {
        path,
        range,
        terminal: Some(terminal),
        ..
    } = item
    else {
        return Err(());
    };
    if path.as_ref() != expected_path.as_str() {
        return Err(());
    }
    match (terminal, expected_domain, key, identities) {
        (
            UnitRowItemTerminal::StructuralMatch { kind, .. },
            DetailedCodeQueryDomain::StructuralMatch,
            DetailedCodeQueryKey::StructuralMatch {
                kind: detailed_kind,
                ..
            },
            UnitRowIdentities::Primary(identity),
        ) if kind.as_ref() == detailed_kind.as_str() => Ok((
            PolicyQueryResultRef::StructuralMatch {
                kind: detailed_kind.clone(),
                location: location.clone(),
                identity: validated_provenance_identity(identity.as_ref()),
            },
            false,
        )),
        (
            UnitRowItemTerminal::Declaration { kind, fq_name },
            DetailedCodeQueryDomain::Declaration,
            DetailedCodeQueryKey::Declaration {
                kind: detailed_kind,
                fq_name: detailed_fq_name,
                ..
            },
            UnitRowIdentities::Primary(identity),
        ) if kind.as_ref() == detailed_kind.as_str()
            && fq_name.as_ref() == detailed_fq_name.as_str() =>
        {
            Ok((
                PolicyQueryResultRef::Declaration {
                    kind: detailed_kind.clone(),
                    fq_name: detailed_fq_name.clone(),
                    location: location.clone(),
                    identity: validated_provenance_identity(identity.as_ref()),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::Binding {
                id, ast_id, name, ..
            },
            DetailedCodeQueryDomain::Binding,
            DetailedCodeQueryKey::Binding {
                id: detailed_id,
                ast_id: detailed_ast_id,
                name: detailed_name,
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id
            && ast_id.as_deref() == detailed_ast_id.as_deref()
            && name.as_ref() == detailed_name.as_str()
            && range_matches_location(*range, location) =>
        {
            Ok((
                PolicyQueryResultRef::Binding {
                    id: detailed_id.clone(),
                    ast_id: detailed_ast_id.clone(),
                    name: detailed_name.clone(),
                    location: location.clone(),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
            },
            DetailedCodeQueryDomain::Occurrence,
            DetailedCodeQueryKey::Occurrence {
                id: detailed_id,
                ast_id: detailed_ast_id,
                role: detailed_role,
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id
            && ast_id.as_ref() == detailed_ast_id
            && role.as_ref() == detailed_role
            && range_matches_location(*range, location) =>
        {
            Ok((
                PolicyQueryResultRef::Occurrence {
                    id: detailed_id.clone(),
                    ast_id: detailed_ast_id.clone(),
                    class: class.to_string(),
                    role: detailed_role.clone(),
                    namespace: namespace.to_string(),
                    location: location.clone(),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::File,
            DetailedCodeQueryDomain::File,
            DetailedCodeQueryKey::File,
            UnitRowIdentities::None,
        ) => Ok((PolicyQueryResultRef::file(expected_path.clone()), false)),
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::Export,
            DetailedCodeQueryKey::Export {
                id,
                form,
                exported_name,
                local_definition: detailed_definition,
            },
            UnitRowIdentities::None,
        ) if unit_row_label(item, "id")? == id
            && unit_row_label(item, "form")? == form
            && unit_row_label(item, "exported_name")? == exported_name
            && range_matches_location(*range, location) =>
        {
            let target_fq_name = match item.field("target_fq_name").map_err(|_| ())? {
                None => None,
                Some(CodeQueryRowScalarRef::String(value)) => Some(value.to_owned()),
                _ => return Err(()),
            };
            let definition_status = unit_row_optional_label(item, "definition_status")?;
            let binding_name = unit_row_optional_label(item, "definition_binding_name")?;
            let binding_kind = unit_row_optional_label(item, "definition_binding_kind")?;
            let binding_start_byte =
                unit_row_optional_usize(item, "definition_binding_start_byte")?;
            let binding_end_byte = unit_row_optional_usize(item, "definition_binding_end_byte")?;
            let binding_start_line =
                unit_row_optional_usize(item, "definition_binding_start_line")?;
            let binding_start_column =
                unit_row_optional_usize(item, "definition_binding_start_column")?;
            let binding_end_line = unit_row_optional_usize(item, "definition_binding_end_line")?;
            let binding_end_column =
                unit_row_optional_usize(item, "definition_binding_end_column")?;
            let no_binding_fields = binding_name.is_none()
                && binding_kind.is_none()
                && binding_start_byte.is_none()
                && binding_end_byte.is_none()
                && binding_start_line.is_none()
                && binding_start_column.is_none()
                && binding_end_line.is_none()
                && binding_end_column.is_none();
            let local_definition = match detailed_definition {
                None if definition_status.is_none() && no_binding_fields => None,
                Some(DetailedCodeQueryExportLocalDefinition::Undefined)
                    if definition_status == Some("undefined") && no_binding_fields =>
                {
                    Some(PolicyExportLocalDefinition::Undefined)
                }
                Some(DetailedCodeQueryExportLocalDefinition::Unknown)
                    if definition_status == Some("unknown") && no_binding_fields =>
                {
                    Some(PolicyExportLocalDefinition::Unknown)
                }
                Some(DetailedCodeQueryExportLocalDefinition::Defined {
                    binding_name: detailed_name,
                    binding_kind: detailed_kind,
                    start_byte: detailed_start_byte,
                    end_byte: detailed_end_byte,
                    range: detailed_range,
                }) if definition_status == Some("defined")
                    && binding_name == Some(detailed_name.as_str())
                    && binding_kind == Some(detailed_kind.as_str())
                    && binding_start_byte == Some(*detailed_start_byte)
                    && binding_end_byte == Some(*detailed_end_byte)
                    && binding_start_line == Some(detailed_range.start_line)
                    && binding_start_column == Some(detailed_range.start_column)
                    && binding_end_line == Some(detailed_range.end_line)
                    && binding_end_column == Some(detailed_range.end_column) =>
                {
                    let binding_location = policy_span_location(
                        expected_path.clone(),
                        &(*detailed_start_byte..*detailed_end_byte),
                        *detailed_range,
                    )?;
                    Some(PolicyExportLocalDefinition::Defined {
                        binding_name: detailed_name.clone(),
                        binding_kind: detailed_kind.clone(),
                        binding_location,
                    })
                }
                _ => return Err(()),
            };
            Ok((
                PolicyQueryResultRef::Export {
                    location: location.clone(),
                    id: id.clone(),
                    form: form.clone(),
                    exported_name: exported_name.clone(),
                    target_fq_name,
                    local_definition,
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::DependencyEvidence,
            DetailedCodeQueryKey::DependencyEvidence {
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
            },
            UnitRowIdentities::None,
        ) => Ok((
            PolicyQueryResultRef::DependencyEvidence {
                location: location.clone(),
                id: id.clone(),
                ecosystem: ecosystem.clone(),
                package: package.clone(),
                evidence_kind: evidence_kind.clone(),
                scope: scope.clone(),
                source_digest: source_digest.clone(),
                version_requirement: version_requirement.clone(),
                exact_version: exact_version.clone(),
                source: source.clone(),
                declared_by: declared_by.clone(),
            },
            false,
        )),
        // Authored configuration facts are exact parser rows. The policy
        // terminal keeps the fact's workspace path and byte span through the
        // structural envelope while carrying no semantic identity: a
        // configuration fact is evidence about a document, never about a
        // resolved declaration.
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::ConfigurationFact,
            DetailedCodeQueryKey::ConfigurationFact { .. },
            UnitRowIdentities::None,
        ) => {
            let DetailedCodeQueryKey::ConfigurationFact { id, fact_id } = key else {
                unreachable!();
            };
            Ok((
                PolicyQueryResultRef::ConfigurationFact {
                    location: location.clone(),
                    id: id.clone(),
                    fact_id: fact_id.clone(),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::CppExpression,
            DetailedCodeQueryKey::CppExpression { .. },
            UnitRowIdentities::None,
        ) => Ok((
            PolicyQueryResultRef::StructuralMatch {
                kind: "cpp_expression".to_owned(),
                location: location.clone(),
                identity: None,
            },
            false,
        )),
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::PythonRuleFact,
            DetailedCodeQueryKey::PythonRuleFact { relation, .. },
            UnitRowIdentities::None,
        ) => Ok((
            PolicyQueryResultRef::StructuralMatch {
                kind: relation.clone(),
                location: location.clone(),
                identity: None,
            },
            false,
        )),
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::RustMarkerImpl,
            DetailedCodeQueryKey::RustMarkerImpl { .. },
            UnitRowIdentities::Primary(identity),
        ) => Ok((
            PolicyQueryResultRef::StructuralMatch {
                kind: unit_row_label(item, "trait")?.to_owned(),
                location: location.clone(),
                identity: validated_provenance_identity(identity.as_ref()),
            },
            false,
        )),
        (
            UnitRowItemTerminal::RustPointerFinding { .. },
            DetailedCodeQueryDomain::RustPointerFinding,
            DetailedCodeQueryKey::RustPointerFinding { .. },
            UnitRowIdentities::Primary(identity),
        ) => Ok((
            PolicyQueryResultRef::StructuralMatch {
                kind: unit_row_label(item, "relation")?.to_owned(),
                location: location.clone(),
                identity: validated_provenance_identity(identity.as_ref()),
            },
            false,
        )),
        (
            UnitRowItemTerminal::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
            },
            DetailedCodeQueryDomain::PythonHierarchyFact,
            DetailedCodeQueryKey::PythonHierarchyFact {
                id: key_id,
                root_id: key_root,
                declaration_id: key_declaration,
                owner_id: key_owner,
                target_id: key_target,
                target_owner_id: key_target_owner,
                fact_kind: key_kind,
                outcome: key_outcome,
                coverage: key_coverage,
                reason: key_reason,
                ancestry_basis: key_basis,
            },
            UnitRowIdentities::None,
        ) if id == key_id
            && root_id == key_root
            && declaration_id == key_declaration
            && owner_id == key_owner
            && target_id == key_target
            && target_owner_id == key_target_owner
            && fact_kind == key_kind
            && outcome == key_outcome
            && coverage == key_coverage
            && reason == key_reason
            && ancestry_basis == key_basis =>
        {
            Ok((
                PolicyQueryResultRef::PythonHierarchyFact {
                    id: id.clone(),
                    root_id: root_id.clone(),
                    declaration_id: declaration_id.clone(),
                    owner_id: owner_id.clone(),
                    target_id: target_id.clone(),
                    target_owner_id: target_owner_id.clone(),
                    fact_kind: fact_kind.clone(),
                    outcome: outcome.clone(),
                    coverage: coverage.clone(),
                    reason: reason.clone(),
                    location: location.clone(),
                    ancestry_basis: ancestry_basis.clone(),
                },
                false,
            ))
        }
        // A cross-domain row keeps both identities and both anchors: the row
        // location is the code row (or a configuration witness's fact), and a
        // carried configuration fact keeps its own exact span (#3284).
        (
            UnitRowItemTerminal::CrossDomain {
                operator,
                domain,
                configuration,
                dependency_mitigation,
            },
            DetailedCodeQueryDomain::CrossDomain,
            DetailedCodeQueryKey::CrossDomain {
                id,
                code_id,
                configuration_id,
            },
            UnitRowIdentities::None,
        ) => {
            let configuration_location = configuration
                .as_ref()
                .map(|anchor| {
                    policy_span_location(
                        WorkspaceRelativePath::try_from_path(std::path::Path::new(
                            anchor.path.as_ref(),
                        ))
                        .map_err(|_| ())?,
                        &(anchor.start_byte..anchor.end_byte),
                        anchor.range,
                    )
                })
                .transpose()?;
            let dependency_mitigation = dependency_mitigation
                .as_ref()
                .map(|evidence| {
                    let configuration_contributors = evidence
                        .contributors
                        .iter()
                        .map(|anchor| {
                            policy_span_location(
                                WorkspaceRelativePath::try_from_path(std::path::Path::new(
                                    anchor.path.as_ref(),
                                ))
                                .map_err(|_| ())?,
                                &(anchor.start_byte..anchor.end_byte),
                                anchor.range,
                            )
                        })
                        .collect::<Result<Vec<_>, ()>>()?;
                    Ok::<_, ()>(super::finding::PolicyDependencyMitigation {
                        dependency_id: evidence.dependency_id.clone(),
                        owner: evidence.owner.clone(),
                        mapping_id: evidence.mapping_id.clone(),
                        mitigated: evidence.mitigated,
                        effective_configuration: evidence.effective.clone(),
                        configuration_contributors,
                    })
                })
                .transpose()?;
            Ok((
                PolicyQueryResultRef::CrossDomain {
                    location: location.clone(),
                    id: id.clone(),
                    operator: operator.to_string(),
                    domain: domain.to_string(),
                    code_id: code_id.clone(),
                    configuration_id: configuration_id.clone(),
                    configuration_location,
                    dependency_mitigation,
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::ReferenceSite {
                proof,
                target_fq_name,
                usage_kind,
                reference_facets,
            },
            DetailedCodeQueryDomain::ReferenceSite,
            DetailedCodeQueryKey::ReferenceSite {
                target_fq_name: detailed_target,
                ..
            },
            UnitRowIdentities::ReferenceTarget(target_identity),
        ) if target_fq_name.as_ref() == detailed_target.as_str() => {
            let target_identity = validated_provenance_identity(target_identity.as_ref());
            let identity_uncertain = &**proof == "proven" && target_identity.is_none();
            Ok((
                PolicyQueryResultRef::ReferenceSite {
                    location: location.clone(),
                    target_fq_name: detailed_target.clone(),
                    target_identity,
                    usage_kind: Some(usage_kind.to_string()),
                    reference_facets: reference_facets.clone(),
                    proof: if identity_uncertain {
                        PolicyQueryProof::NameBased
                    } else {
                        policy_query_proof(proof)
                    },
                },
                identity_uncertain,
            ))
        }
        (
            UnitRowItemTerminal::ReferenceEdge {
                id,
                proof,
                reference_facets,
                ..
            },
            DetailedCodeQueryDomain::ReferenceEdge,
            DetailedCodeQueryKey::ReferenceEdge {
                id: detailed_id,
                ast_id,
                target_fq_name,
                ..
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id && range_matches_location(*range, location) => Ok((
            PolicyQueryResultRef::ReferenceEdge {
                location: location.clone(),
                id: detailed_id.clone(),
                ast_id: ast_id.clone(),
                target_fq_name: target_fq_name.clone(),
                reference_facets: reference_facets.clone(),
                proof: policy_query_proof(proof),
            },
            false,
        )),
        (
            UnitRowItemTerminal::CallSite {
                proof,
                caller_fq_name,
                callee_fq_name,
            },
            DetailedCodeQueryDomain::CallSite,
            DetailedCodeQueryKey::CallSite {
                caller_fq_name: detailed_caller,
                callee_fq_name: detailed_callee,
                ..
            },
            UnitRowIdentities::Call { caller, callee },
        ) if caller_fq_name.as_ref() == detailed_caller.as_str()
            && callee_fq_name.as_ref() == detailed_callee.as_str() =>
        {
            let caller_identity = validated_provenance_identity(caller.as_ref());
            let callee_identity = validated_provenance_identity(callee.as_ref());
            let identity_uncertain =
                &**proof == "proven" && (caller_identity.is_none() || callee_identity.is_none());
            Ok((
                PolicyQueryResultRef::CallSite {
                    location: location.clone(),
                    caller_fq_name: detailed_caller.clone(),
                    caller_identity,
                    callee_fq_name: detailed_callee.clone(),
                    callee_identity,
                    proof: if identity_uncertain {
                        PolicyQueryProof::NameBased
                    } else {
                        policy_query_proof(proof)
                    },
                },
                identity_uncertain,
            ))
        }
        (
            UnitRowItemTerminal::ExpressionSite {
                input_kind,
                parameter_index,
                parameter_name,
            },
            DetailedCodeQueryDomain::ExpressionSite,
            DetailedCodeQueryKey::ExpressionSite {
                input_kind: detailed_input,
                parameter_index: detailed_index,
                parameter_name: detailed_name,
            },
            UnitRowIdentities::None,
        ) if input_kind.as_ref() == detailed_input.as_str()
            && parameter_index.and_then(|index| u32::try_from(index).ok()) == *detailed_index
            && parameter_name.as_deref() == detailed_name.as_deref() =>
        {
            Ok((
                PolicyQueryResultRef::ExpressionSite {
                    location: location.clone(),
                    input_kind: detailed_input.clone(),
                    parameter_index: *detailed_index,
                    parameter_name: detailed_name.clone(),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::GenerationSite { id, ast_id, kind },
            DetailedCodeQueryDomain::GenerationSite,
            DetailedCodeQueryKey::GenerationSite {
                id: detailed_id,
                ast_id: detailed_ast_id,
                kind: detailed_kind,
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id.as_str()
            && ast_id.as_deref() == detailed_ast_id.as_deref()
            && kind.as_ref() == detailed_kind.as_str() =>
        {
            Ok((
                PolicyQueryResultRef::GenerationSite {
                    location: location.clone(),
                    id: detailed_id.clone(),
                    ast_id: detailed_ast_id.clone(),
                    kind: detailed_kind.clone(),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::DecoratedParameter {
                id, parameter_id, ..
            },
            DetailedCodeQueryDomain::DecoratedParameter,
            DetailedCodeQueryKey::DecoratedParameter {
                id: detailed_id,
                parameter_id: detailed_parameter_id,
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id.as_str()
            && parameter_id.as_ref() == detailed_parameter_id.as_str()
            && *range
                == location.region().map(|region| CodeQueryRange {
                    start_line: region.start_line() as usize,
                    start_column: region.start_column() as usize,
                    end_line: region.end_line() as usize,
                    end_column: region.end_column() as usize,
                }) =>
        {
            Ok((
                // The policy report has one source-backed terminal structural
                // result shape. Preserve the decorated parameter's exact span as
                // a structural match so matched-value binding can ask the semantic
                // oracle for the corresponding parameter value.
                PolicyQueryResultRef::StructuralMatch {
                    kind: "parameter".to_owned(),
                    location: location.clone(),
                    identity: None,
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::JsxAttributeValue {
                id,
                ast_id,
                element_identity,
                coverage,
                ..
            },
            DetailedCodeQueryDomain::JsxAttributeValue,
            DetailedCodeQueryKey::JsxAttributeValue {
                id: detailed_id,
                ast_id: detailed_ast_id,
            },
            UnitRowIdentities::Primary(_),
        ) if id.as_ref() == detailed_id.as_str() && ast_id.as_ref() == detailed_ast_id.as_str() => {
            Ok((
                PolicyQueryResultRef::JsxAttributeValue {
                    location: location.clone(),
                    ast_id: detailed_ast_id.clone(),
                    element_identity: element_identity.to_string(),
                    coverage: coverage.to_string(),
                },
                &**coverage != "complete",
            ))
        }
        (
            UnitRowItemTerminal::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
            },
            DetailedCodeQueryDomain::FieldWriteValue,
            DetailedCodeQueryKey::FieldWriteValue {
                id: detailed_id,
                assignment_ast_id: detailed_assignment_ast_id,
                rhs_ast_id: detailed_rhs_ast_id,
                receiver_identity_id: detailed_receiver_identity_id,
                member_target_id: detailed_member_target_id,
            },
            UnitRowIdentities::Primary(_),
        ) if id.as_ref() == detailed_id.as_str()
            && assignment_ast_id.as_ref() == detailed_assignment_ast_id.as_str()
            && rhs_ast_id.as_ref() == detailed_rhs_ast_id.as_str()
            && receiver_identity_id.as_ref() == detailed_receiver_identity_id.as_str()
            && member_target_id.as_ref() == detailed_member_target_id.as_str()
            && &**proof == "precise"
            && &**completeness == "complete"
            && &**coverage == "exhaustive" =>
        {
            Ok((
                PolicyQueryResultRef::FieldWriteValue {
                    location: location.clone(),
                    assignment_ast_id: assignment_ast_id.to_string(),
                    rhs_ast_id: detailed_rhs_ast_id.clone(),
                    receiver_identity_id: receiver_identity_id.to_string(),
                    member_target_id: detailed_member_target_id.clone(),
                    proof: proof.to_string(),
                    completeness: completeness.to_string(),
                    coverage: coverage.to_string(),
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::Directive { id, .. },
            DetailedCodeQueryDomain::Directive,
            DetailedCodeQueryKey::Directive { id: detailed_id },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id
            && item.range.is_some()
            && range_matches_location(*range, location) =>
        {
            Ok((
                PolicyQueryResultRef::Directive {
                    location: location.clone(),
                },
                false,
            ))
        }
        (UnitRowItemTerminal::SourcePosition, domain, key, UnitRowIdentities::None)
            if match_domain(domain).is_none()
                && item.range.is_some()
                && key.domain() == domain
                && range_matches_location(*range, location) =>
        {
            Ok((
                PolicyQueryResultRef::StructuralMatch {
                    kind: domain.label().to_owned(),
                    location: location.clone(),
                    identity: None,
                },
                false,
            ))
        }
        (
            UnitRowItemTerminal::SourcePosition,
            DetailedCodeQueryDomain::CallableMetrics,
            DetailedCodeQueryKey::CallableMetrics { .. },
            UnitRowIdentities::None,
        ) if item.range.is_some() && range_matches_location(*range, location) => Ok((
            PolicyQueryResultRef::StructuralMatch {
                kind: "callable_metrics".to_owned(),
                location: location.clone(),
                identity: None,
            },
            false,
        )),
        _ => Err(()),
    }
}

fn source_backed_analysis_terminal_domain(domain: DetailedCodeQueryDomain) -> bool {
    matches!(
        domain,
        DetailedCodeQueryDomain::DispatchTarget
            | DetailedCodeQueryDomain::CallShape
            | DetailedCodeQueryDomain::CallableSignature
            | DetailedCodeQueryDomain::SignatureParameter
    )
}

fn proof_certainty(proof: &str) -> (Vec<CertaintyReason>, ProofState) {
    if proof == "proven" {
        (Vec::new(), ProofState::Proven)
    } else {
        (
            vec![CertaintyReason::NameBasedResolution],
            ProofState::Unproven,
        )
    }
}

fn policy_span_location(
    path: WorkspaceRelativePath,
    byte_span: &std::ops::Range<usize>,
    range: CodeQueryRange,
) -> Result<PolicySourceLocation, ()> {
    PolicySourceLocation::span_from_coordinates(
        path,
        u64::try_from(byte_span.start).map_err(|_| ())?,
        u64::try_from(byte_span.end).map_err(|_| ())?,
        u64::try_from(range.start_line).map_err(|_| ())?,
        u64::try_from(range.start_column).map_err(|_| ())?,
        u64::try_from(range.end_line).map_err(|_| ())?,
        u64::try_from(range.end_column).map_err(|_| ())?,
    )
    .map_err(|_| ())
}

fn range_matches_location(range: Option<CodeQueryRange>, location: &PolicySourceLocation) -> bool {
    let Some(range) = range else {
        return false;
    };
    location.region().is_some_and(|region| {
        range
            == CodeQueryRange {
                start_line: region.start_line() as usize,
                start_column: region.start_column() as usize,
                end_line: region.end_line() as usize,
                end_column: region.end_column() as usize,
            }
    })
}

fn adapt_provenance(
    provenance: UnitRowItemProvenance,
    detailed: UnitRowProvenance,
) -> Result<(PolicyQueryProvenance, bool, bool), ()> {
    if provenance.branch != detailed.branch || provenance.steps.len() != detailed.steps.len() {
        return Err(());
    }
    let branch = provenance
        .branch
        .into_iter()
        .map(|branch| u32::try_from(branch).map_err(|_| ()))
        .collect::<Result<Vec<_>, _>>()?;
    let (seed, mut partial, mut identity_uncertain) =
        adapt_provenance_ref(provenance.seed, detailed.seed)?;
    let steps = provenance
        .steps
        .into_iter()
        .zip(detailed.steps)
        .map(|(step, detailed)| {
            if step.op.as_ref() != detailed.op.as_str()
                || step.via.is_some() != detailed.via.is_some()
            {
                return Err(());
            }
            let (result, result_partial, result_identity_uncertain) =
                adapt_provenance_ref(step.result, detailed.result)?;
            partial |= result_partial;
            identity_uncertain |= result_identity_uncertain;
            let via = match (step.via, detailed.via) {
                (Some(value), Some(detailed)) => {
                    let (value, via_partial, via_identity_uncertain) =
                        adapt_provenance_ref(value, detailed)?;
                    partial |= via_partial;
                    identity_uncertain |= via_identity_uncertain;
                    Some(value)
                }
                (None, None) => None,
                _ => return Err(()),
            };
            PolicyQueryProvenanceStep::try_new(detailed.op, result, via).map_err(|_| ())
        })
        .collect::<Result<Vec<_>, _>>()?;
    PolicyQueryProvenance::try_new(branch, seed, steps)
        .map(|provenance| (provenance, partial, identity_uncertain))
        .map_err(|_| ())
}

fn adapt_provenance_ref(
    value: UnitRowItemRef,
    detailed: UnitRowProvenanceRef,
) -> Result<(PolicyQueryResultRef, bool, bool), ()> {
    if let UnitRowItemRefValue::Procedure { source_owner } = &value.value {
        let UnitRowIdentities::Primary(Some(candidate)) = &detailed.identities else {
            return Err(());
        };
        if value.kind.as_ref() != "procedure"
            || detailed.rel_path != value.path
            || detailed.byte_span.is_none()
            || detailed.display_range.is_none()
            || detailed.source_slice_sha256.is_none()
            || !matches!(detailed.key, DetailedCodeQueryKey::Procedure { .. })
            || !matches!(
                source_owner,
                CodeQueryStableOwnerCandidate::Derived {
                    derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
                    ..
                }
            )
            || detailed.domain != DetailedCodeQueryDomain::Procedure
            || &candidate.candidate != source_owner
            || candidate.rel_path != value.path
        {
            return Err(());
        }
        let identity = validated_provenance_identity(Some(candidate)).ok_or(())?;
        return Ok((
            PolicyQueryResultRef::Procedure {
                source_owner: identity,
            },
            false,
            false,
        ));
    }
    let value_kind = value.kind.clone();
    let kind = value.kind.clone();
    let item_path = value.path.clone();
    let python_hierarchy_fact_ref = value.kind.as_ref() == "python_hierarchy_fact";
    let binding_ref = value.kind.as_ref() == "binding";
    let lexical_scope_ref = value.kind.as_ref() == "lexical_scope";
    let occurrence_ref = value.kind.as_ref() == "occurrence";
    let UnitRowProvenanceRef {
        domain,
        key,
        rel_path,
        byte_span,
        display_range,
        identities,
        source_slice_sha256,
    } = detailed;
    let path = workspace_relative_path(&rel_path)?;
    if item_path.as_ref() != path.as_str() {
        return Err(());
    }
    let source_exact = domain == DetailedCodeQueryDomain::File
        || (source_slice_sha256.is_some() && byte_span.is_some() && display_range.is_some());
    if matches!(&value.value, UnitRowItemRefValue::Unsupported)
        && domain != DetailedCodeQueryDomain::DispatchTarget
    {
        let reference = if source_exact {
            match (byte_span.as_ref(), display_range) {
                (Some(byte_span), Some(range)) => PolicyQueryResultRef::Unsupported {
                    query_result_kind: value.kind.to_string(),
                    location: Some(policy_span_location(path.clone(), byte_span, range)?),
                },
                _ => unsupported_provenance_ref(&value.kind, path),
            }
        } else {
            unsupported_provenance_ref(&value.kind, path)
        };
        return Ok((reference, true, false));
    }
    if !source_exact {
        return Ok((unsupported_provenance_ref(&kind, path), true, false));
    }

    let mut identity_uncertain = false;
    let unsupported = matches!(&value.value, UnitRowItemRefValue::Unsupported);
    let provenance_partial = unsupported
        && matches!(
            domain,
            DetailedCodeQueryDomain::CallShape
                | DetailedCodeQueryDomain::CallArgumentGroup
                | DetailedCodeQueryDomain::CallArgument
                | DetailedCodeQueryDomain::CallBinding
        )
        || matches!(&value.value, UnitRowItemRefValue::PythonHierarchyFact { coverage, .. } if coverage != "complete")
        || matches!(&value.value, UnitRowItemRefValue::CallableSignature { coverage, .. } if coverage.as_ref() != "exact");
    let adapted = match (value.value, domain, key, identities) {
        (
            UnitRowItemRefValue::Directive { id, range },
            DetailedCodeQueryDomain::Directive,
            DetailedCodeQueryKey::Directive { id: detailed_id },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id
            && Some(range) == display_range
            && value_kind.as_ref() == "directive" =>
        {
            PolicyQueryResultRef::Directive {
                location: policy_span_location(path, byte_span.as_ref().ok_or(())?, range)?,
            }
        }
        // Analysis-only rows such as call shapes and call bindings are not
        // terminal policy result families, but they can still occur in the
        // provenance of a source-backed structural finding. Preserve their
        // exact anchor without pretending the policy adapter has a typed
        // payload for them.
        (
            UnitRowItemRefValue::Unsupported,
            DetailedCodeQueryDomain::CallShape
            | DetailedCodeQueryDomain::CallArgumentGroup
            | DetailedCodeQueryDomain::CallArgument
            | DetailedCodeQueryDomain::CallBinding,
            _,
            _,
        ) => PolicyQueryResultRef::Unsupported {
            query_result_kind: kind.to_string(),
            location: Some(policy_span_location(
                path,
                byte_span.as_ref().ok_or(())?,
                display_range.ok_or(())?,
            )?),
        },
        (
            UnitRowItemRefValue::StructuralMatch {
                kind,
                node_range: Some(range),
            },
            DetailedCodeQueryDomain::StructuralMatch,
            DetailedCodeQueryKey::StructuralMatch {
                kind: detailed_kind,
                ..
            },
            UnitRowIdentities::Primary(identity),
        ) if kind.as_ref() == detailed_kind.as_str() && Some(range) == display_range => {
            PolicyQueryResultRef::StructuralMatch {
                kind: detailed_kind,
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                identity: validated_provenance_identity(identity.as_ref()),
            }
        }
        (
            UnitRowItemRefValue::StructuralMatch {
                kind,
                node_range: Some(range),
            },
            DetailedCodeQueryDomain::PythonRuleFact,
            DetailedCodeQueryKey::PythonRuleFact { relation, .. },
            UnitRowIdentities::None,
        ) if value_kind.as_ref() == "python_rule_fact"
            && kind.as_ref() == relation
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::StructuralMatch {
                kind: relation,
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                identity: None,
            }
        }
        (
            UnitRowItemRefValue::StructuralMatch {
                kind,
                node_range: Some(range),
            },
            DetailedCodeQueryDomain::RustMarkerImpl,
            DetailedCodeQueryKey::RustMarkerImpl { .. },
            UnitRowIdentities::Primary(identity),
        ) if value_kind.as_ref() == "rust_marker_impl" && Some(range) == display_range => {
            PolicyQueryResultRef::StructuralMatch {
                kind: kind.to_string(),
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                identity: validated_provenance_identity(identity.as_ref()),
            }
        }
        (
            UnitRowItemRefValue::StructuralMatch {
                kind,
                node_range: Some(range),
            },
            DetailedCodeQueryDomain::RustPointerFinding,
            DetailedCodeQueryKey::RustPointerFinding { .. },
            UnitRowIdentities::Primary(identity),
        ) if value_kind.as_ref() == "rust_pointer_finding" && Some(range) == display_range => {
            PolicyQueryResultRef::StructuralMatch {
                kind: kind.to_string(),
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                identity: validated_provenance_identity(identity.as_ref()),
            }
        }
        (
            UnitRowItemRefValue::Binding {
                id,
                ast_id,
                name,
                range,
                ..
            },
            DetailedCodeQueryDomain::Binding,
            DetailedCodeQueryKey::Binding {
                id: detailed_id,
                ast_id: detailed_ast_id,
                name: detailed_name,
            },
            UnitRowIdentities::None,
        ) if binding_ref
            && id.as_ref() == detailed_id
            && ast_id.as_deref() == detailed_ast_id.as_deref()
            && name.as_ref() == detailed_name.as_str()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::Binding {
                id: detailed_id,
                ast_id: detailed_ast_id,
                name: detailed_name,
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
            }
        }
        (
            UnitRowItemRefValue::LexicalScope {
                id,
                ast_id,
                index,
                range,
            },
            DetailedCodeQueryDomain::LexicalScope,
            DetailedCodeQueryKey::LexicalScope {
                id: detailed_id,
                ast_id: detailed_ast_id,
                index: detailed_index,
            },
            UnitRowIdentities::None,
        ) if lexical_scope_ref
            && id.as_ref() == detailed_id
            && ast_id.as_deref() == detailed_ast_id.as_deref()
            && index == detailed_index
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::LexicalScope {
                id: detailed_id,
                ast_id: detailed_ast_id,
                index: detailed_index,
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
            }
        }
        (
            UnitRowItemRefValue::Occurrence {
                id,
                ast_id,
                role,
                class,
                namespace,
                range,
            },
            DetailedCodeQueryDomain::Occurrence,
            DetailedCodeQueryKey::Occurrence {
                id: detailed_id,
                ast_id: detailed_ast_id,
                role: detailed_role,
            },
            UnitRowIdentities::None,
        ) if occurrence_ref
            && id.as_ref() == detailed_id
            && ast_id.as_ref() == detailed_ast_id
            && role.as_ref() == detailed_role
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::Occurrence {
                id: detailed_id,
                ast_id: detailed_ast_id,
                class: class.to_string(),
                role: detailed_role,
                namespace: namespace.to_string(),
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
            }
        }
        (
            UnitRowItemRefValue::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                range,
                ancestry_basis,
            },
            DetailedCodeQueryDomain::PythonHierarchyFact,
            DetailedCodeQueryKey::PythonHierarchyFact {
                id: key_id,
                root_id: key_root,
                declaration_id: key_declaration,
                owner_id: key_owner,
                target_id: key_target,
                target_owner_id: key_target_owner,
                fact_kind: key_kind,
                outcome: key_outcome,
                coverage: key_coverage,
                reason: key_reason,
                ancestry_basis: key_basis,
            },
            UnitRowIdentities::None,
        ) if python_hierarchy_fact_ref
            && Some(range) == display_range
            && id == key_id
            && root_id == key_root
            && declaration_id == key_declaration
            && owner_id == key_owner
            && target_id == key_target
            && target_owner_id == key_target_owner
            && fact_kind == key_kind
            && outcome == key_outcome
            && coverage == key_coverage
            && reason == key_reason
            && ancestry_basis == key_basis =>
        {
            PolicyQueryResultRef::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
            }
        }
        (
            UnitRowItemRefValue::CallableSignature {
                id,
                declaration_id,
                site_id,
                range,
                ..
            },
            DetailedCodeQueryDomain::CallableSignature,
            DetailedCodeQueryKey::CallableSignature {
                id: detailed_id,
                declaration_id: detailed_declaration_id,
                site_id: detailed_site_id,
            },
            UnitRowIdentities::None,
        ) if value_kind.as_ref() == "callable_signature"
            && id.as_ref() == detailed_id.as_str()
            && declaration_id.as_deref() == Some(detailed_declaration_id.as_str())
            && site_id.as_ref() == detailed_site_id.as_str()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::StructuralMatch {
                kind: "callable_signature".to_owned(),
                location: policy_span_location(path, byte_span.as_ref().ok_or(())?, range)?,
                identity: None,
            }
        }
        (
            UnitRowItemRefValue::SignatureParameter {
                id,
                signature_id,
                range,
                ..
            },
            DetailedCodeQueryDomain::SignatureParameter,
            DetailedCodeQueryKey::SignatureParameter {
                id: detailed_id,
                signature_id: detailed_signature_id,
            },
            UnitRowIdentities::None,
        ) if value_kind.as_ref() == "signature_parameter"
            && id.as_ref() == detailed_id.as_str()
            && signature_id.as_ref() == detailed_signature_id.as_str()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::StructuralMatch {
                kind: "signature_parameter".to_owned(),
                location: policy_span_location(path, byte_span.as_ref().ok_or(())?, range)?,
                identity: None,
            }
        }
        (
            UnitRowItemRefValue::DecoratedParameter {
                id,
                parameter_id,
                range,
            },
            DetailedCodeQueryDomain::DecoratedParameter,
            DetailedCodeQueryKey::DecoratedParameter {
                id: detailed_id,
                parameter_id: detailed_parameter_id,
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id.as_str()
            && parameter_id.as_ref() == detailed_parameter_id.as_str()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::StructuralMatch {
                kind: "parameter".to_owned(),
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                identity: None,
            }
        }
        (
            UnitRowItemRefValue::StructuralMatch {
                kind,
                node_range: Some(range),
            },
            DetailedCodeQueryDomain::CppExpression,
            DetailedCodeQueryKey::CppExpression { .. },
            UnitRowIdentities::None,
        ) if Some(range) == display_range => PolicyQueryResultRef::StructuralMatch {
            kind: kind.to_string(),
            location: policy_span_location(
                path,
                byte_span.as_ref().ok_or(())?,
                display_range.ok_or(())?,
            )?,
            identity: None,
        },
        (
            UnitRowItemRefValue::Declaration {
                kind,
                fq_name,
                node_range: Some(range),
            },
            DetailedCodeQueryDomain::Declaration,
            DetailedCodeQueryKey::Declaration {
                kind: detailed_kind,
                fq_name: detailed_fq_name,
                ..
            },
            UnitRowIdentities::Primary(identity),
        ) if kind.as_ref() == detailed_kind.as_str()
            && fq_name.as_ref() == detailed_fq_name.as_str()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::Declaration {
                kind: detailed_kind,
                fq_name: detailed_fq_name,
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                identity: validated_provenance_identity(identity.as_ref()),
            }
        }
        (
            UnitRowItemRefValue::File,
            DetailedCodeQueryDomain::File,
            DetailedCodeQueryKey::File,
            UnitRowIdentities::None,
        ) if byte_span.is_none() && display_range.is_none() => PolicyQueryResultRef::file(path),
        (
            UnitRowItemRefValue::GenerationSite {
                id,
                ast_id,
                kind,
                range,
            },
            DetailedCodeQueryDomain::GenerationSite,
            DetailedCodeQueryKey::GenerationSite {
                id: detailed_id,
                ast_id: detailed_ast_id,
                kind: detailed_kind,
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id.as_str()
            && ast_id.as_deref() == detailed_ast_id.as_deref()
            && kind.as_ref() == detailed_kind.as_str()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::GenerationSite {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                id: detailed_id,
                ast_id: detailed_ast_id,
                kind: detailed_kind,
            }
        }
        (
            UnitRowItemRefValue::ReferenceSite {
                range,
                target_fq_name,
                usage_kind,
                proof,
                reference_facets,
            },
            DetailedCodeQueryDomain::ReferenceSite,
            DetailedCodeQueryKey::ReferenceSite {
                target_fq_name: detailed_target,
                ..
            },
            UnitRowIdentities::ReferenceTarget(target_identity),
        ) if target_fq_name.as_ref() == detailed_target.as_str()
            && Some(range) == display_range =>
        {
            let target_identity = validated_provenance_identity(target_identity.as_ref());
            identity_uncertain = &*proof == "proven" && target_identity.is_none();
            PolicyQueryResultRef::ReferenceSite {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                target_fq_name: detailed_target,
                target_identity,
                usage_kind: usage_kind.map(|kind| kind.to_string()),
                reference_facets: reference_facets.clone(),
                proof: if identity_uncertain {
                    PolicyQueryProof::NameBased
                } else {
                    policy_query_proof(&proof)
                },
            }
        }
        (
            UnitRowItemRefValue::ReferenceEdge {
                id,
                range,
                proof,
                reference_facets,
            },
            DetailedCodeQueryDomain::ReferenceEdge,
            DetailedCodeQueryKey::ReferenceEdge {
                id: detailed_id,
                ast_id,
                target_fq_name,
                ..
            },
            UnitRowIdentities::None,
        ) if id.as_ref() == detailed_id.as_str() && Some(range) == display_range => {
            PolicyQueryResultRef::ReferenceEdge {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                id: detailed_id,
                ast_id,
                target_fq_name,
                reference_facets,
                proof: policy_query_proof(&proof),
            }
        }
        (
            UnitRowItemRefValue::CallSite {
                range,
                caller_fq_name,
                callee_fq_name,
                proof,
            },
            DetailedCodeQueryDomain::CallSite,
            DetailedCodeQueryKey::CallSite {
                caller_fq_name: detailed_caller,
                callee_fq_name: detailed_callee,
                ..
            },
            UnitRowIdentities::Call { caller, callee },
        ) if caller_fq_name.as_ref() == detailed_caller.as_str()
            && callee_fq_name.as_ref() == detailed_callee.as_str()
            && Some(range) == display_range =>
        {
            let caller_identity = validated_provenance_identity(caller.as_ref());
            let callee_identity = validated_provenance_identity(callee.as_ref());
            identity_uncertain =
                &*proof == "proven" && (caller_identity.is_none() || callee_identity.is_none());
            PolicyQueryResultRef::CallSite {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                caller_fq_name: detailed_caller,
                caller_identity,
                callee_fq_name: detailed_callee,
                callee_identity,
                proof: if identity_uncertain {
                    PolicyQueryProof::NameBased
                } else {
                    policy_query_proof(&proof)
                },
            }
        }
        (
            UnitRowItemRefValue::ExpressionSite {
                range,
                input_kind,
                parameter_index,
                parameter_name,
            },
            DetailedCodeQueryDomain::ExpressionSite,
            DetailedCodeQueryKey::ExpressionSite {
                input_kind: detailed_input,
                parameter_index: detailed_index,
                parameter_name: detailed_name,
            },
            UnitRowIdentities::None,
        ) if input_kind.as_ref() == detailed_input.as_str()
            && parameter_index.and_then(|index| u32::try_from(index).ok()) == detailed_index
            && parameter_name.as_deref() == detailed_name.as_deref()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::ExpressionSite {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                input_kind: detailed_input,
                parameter_index: detailed_index,
                parameter_name: detailed_name,
            }
        }
        (
            UnitRowItemRefValue::JsxAttributeValue {
                id,
                ast_id,
                range,
                element_identity,
                coverage,
            },
            DetailedCodeQueryDomain::JsxAttributeValue,
            DetailedCodeQueryKey::JsxAttributeValue {
                id: detailed_id,
                ast_id: detailed_ast_id,
            },
            UnitRowIdentities::Primary(_),
        ) if id.as_ref() == detailed_id.as_str()
            && ast_id.as_ref() == detailed_ast_id.as_str()
            && Some(range) == display_range =>
        {
            identity_uncertain = &*coverage != "complete";
            PolicyQueryResultRef::JsxAttributeValue {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                ast_id: detailed_ast_id,
                element_identity: element_identity.to_string(),
                coverage: coverage.to_string(),
            }
        }
        (
            UnitRowItemRefValue::MemberTargetAnalysis {
                site_id,
                receiver_range,
                outcome,
                coverage,
                capture,
            },
            DetailedCodeQueryDomain::MemberTargetAnalysis,
            DetailedCodeQueryKey::MemberTargetAnalysis {
                site_id: detailed_site_id,
            },
            UnitRowIdentities::None,
        ) if site_id.as_ref() == detailed_site_id.as_str()
            && Some(receiver_range) == display_range =>
        {
            PolicyQueryResultRef::MemberTargetAnalysis {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                outcome: outcome.to_string(),
                coverage: coverage.to_string(),
                capture: capture.map(|capture| capture.to_string()),
            }
        }
        (
            UnitRowItemRefValue::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                range,
                proof,
                completeness,
                coverage,
            },
            DetailedCodeQueryDomain::FieldWriteValue,
            DetailedCodeQueryKey::FieldWriteValue {
                id: detailed_id,
                assignment_ast_id: detailed_assignment_ast_id,
                rhs_ast_id: detailed_rhs_ast_id,
                receiver_identity_id: detailed_receiver_identity_id,
                member_target_id: detailed_member_target_id,
            },
            UnitRowIdentities::Primary(_),
        ) if id.as_ref() == detailed_id.as_str()
            && assignment_ast_id.as_ref() == detailed_assignment_ast_id.as_str()
            && rhs_ast_id.as_ref() == detailed_rhs_ast_id.as_str()
            && receiver_identity_id.as_ref() == detailed_receiver_identity_id.as_str()
            && member_target_id.as_ref() == detailed_member_target_id.as_str()
            && &*proof == "precise"
            && &*completeness == "complete"
            && &*coverage == "exhaustive"
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::FieldWriteValue {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                assignment_ast_id: assignment_ast_id.to_string(),
                rhs_ast_id: rhs_ast_id.to_string(),
                receiver_identity_id: receiver_identity_id.to_string(),
                member_target_id: member_target_id.to_string(),
                proof: proof.to_string(),
                completeness: completeness.to_string(),
                coverage: coverage.to_string(),
            }
        }
        (
            UnitRowItemRefValue::ReceiverAnalysis {
                range,
                analysis_kind,
                outcome,
                capture,
            },
            DetailedCodeQueryDomain::ReceiverAnalysis,
            DetailedCodeQueryKey::ReceiverAnalysis {
                analysis_kind: detailed_analysis,
                outcome: detailed_outcome,
                capture: detailed_capture,
            },
            UnitRowIdentities::None,
        ) if analysis_kind.as_ref() == detailed_analysis.as_str()
            && outcome.as_ref() == detailed_outcome.as_str()
            && capture.as_deref() == detailed_capture.as_deref()
            && Some(range) == display_range =>
        {
            PolicyQueryResultRef::ReceiverAnalysis {
                location: policy_span_location(
                    path,
                    byte_span.as_ref().ok_or(())?,
                    display_range.ok_or(())?,
                )?,
                analysis_kind: detailed_analysis,
                outcome: detailed_outcome,
                capture: detailed_capture,
            }
        }
        // Dispatch targets are exact semantic rows used to select a call,
        // but the policy finding envelope has no target-row variant. Keep
        // the exact source position in provenance without downgrading the
        // enclosing declaration finding: the target identity was already
        // validated by the structural filter that produced this row.
        (
            UnitRowItemRefValue::Unsupported,
            DetailedCodeQueryDomain::DispatchTarget,
            DetailedCodeQueryKey::DispatchTarget { .. },
            UnitRowIdentities::None,
        ) => PolicyQueryResultRef::Unsupported {
            query_result_kind: "dispatch_target".to_owned(),
            location: Some(policy_span_location(
                path,
                byte_span.as_ref().ok_or(())?,
                display_range.ok_or(())?,
            )?),
        },
        _ => return Err(()),
    };
    Ok((adapted, provenance_partial, identity_uncertain))
}

fn lower_proof_for_missing_identity(proof: ProofMetadata) -> ProofMetadata {
    if proof.state() != ProofState::Proven {
        return proof;
    }
    ProofMetadata::try_new(
        ProofState::Unproven,
        vec![
            ProofReason::PartialWitness,
            ProofReason::analyzer_evidence("stable_target_identity_unavailable")
                .expect("the fixed analyzer evidence label is valid"),
        ],
        proof.evidence_refs().to_vec(),
    )
    .expect("terminal proof has no evidence references and the fixed reasons fit")
}

fn validated_provenance_identity(
    candidate: Option<&UnitRowIdentityCandidate>,
) -> Option<StableSemanticIdentity> {
    let candidate = candidate?;
    let path = workspace_relative_path(&candidate.rel_path).ok()?;
    let identity = match &candidate.candidate {
        CodeQueryStableOwnerCandidate::Declaration { namespace, id } => {
            StableSemanticIdentity::analyzer_declaration_id(namespace, path, id)
        }
        CodeQueryStableOwnerCandidate::Derived {
            namespace,
            derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
            semantic_key,
        } => StableSemanticIdentity::canonical_ast_identity(namespace, path, semantic_key),
        CodeQueryStableOwnerCandidate::Derived {
            derivation: CodeQueryStableOwnerDerivation::SemanticWireId,
            ..
        } => return None,
    };
    identity.ok()
}

fn unsupported_provenance_ref(kind: &str, path: WorkspaceRelativePath) -> PolicyQueryResultRef {
    PolicyQueryResultRef::Unsupported {
        query_result_kind: kind.to_string(),
        location: Some(PolicySourceLocation::artifact(path)),
    }
}

fn policy_query_proof(proof: &str) -> PolicyQueryProof {
    match proof {
        "proven" => PolicyQueryProof::Resolved,
        "unproven" => PolicyQueryProof::NameBased,
        _ => PolicyQueryProof::Unknown,
    }
}

fn match_domain(domain: DetailedCodeQueryDomain) -> Option<MatchResultDomain> {
    match domain {
        DetailedCodeQueryDomain::Directive => Some(MatchResultDomain::Directive),
        DetailedCodeQueryDomain::StructuralMatch => Some(MatchResultDomain::StructuralMatch),
        DetailedCodeQueryDomain::Declaration => Some(MatchResultDomain::Declaration),
        DetailedCodeQueryDomain::ReferenceSite => Some(MatchResultDomain::ReferenceSite),
        DetailedCodeQueryDomain::CallSite => Some(MatchResultDomain::CallSite),
        DetailedCodeQueryDomain::ExpressionSite => Some(MatchResultDomain::ExpressionSite),
        DetailedCodeQueryDomain::JsxAttributeValue => Some(MatchResultDomain::JsxAttributeValue),
        DetailedCodeQueryDomain::FieldWriteValue => Some(MatchResultDomain::FieldWriteValue),
        // Runtime keyed reads are exact source-position rows. Match policies
        // use the existing structural finding envelope while selector policies
        // retain the typed endpoint evidence for taint binding.
        DetailedCodeQueryDomain::RuntimeKeyedReadValue => Some(MatchResultDomain::StructuralMatch),
        // Python rule facts are exact source rows. Their policy finding uses
        // the structural source envelope; selector adaptation retains the
        // typed proof and completeness columns.
        DetailedCodeQueryDomain::PythonRuleFact => Some(MatchResultDomain::StructuralMatch),
        DetailedCodeQueryDomain::RustMarkerImpl => Some(MatchResultDomain::StructuralMatch),
        DetailedCodeQueryDomain::RustPointerFinding => Some(MatchResultDomain::StructuralMatch),
        DetailedCodeQueryDomain::File => Some(MatchResultDomain::File),
        DetailedCodeQueryDomain::Occurrence => Some(MatchResultDomain::Occurrence),
        DetailedCodeQueryDomain::LexicalScope => Some(MatchResultDomain::LexicalScope),
        DetailedCodeQueryDomain::Binding => Some(MatchResultDomain::Binding),
        DetailedCodeQueryDomain::ResolutionCandidate => {
            Some(MatchResultDomain::ResolutionCandidate)
        }
        DetailedCodeQueryDomain::GenerationSite => Some(MatchResultDomain::GenerationSite),
        DetailedCodeQueryDomain::Export => Some(MatchResultDomain::Export),
        DetailedCodeQueryDomain::DeclarationState => Some(MatchResultDomain::DeclarationState),
        // Authored configuration facts are exact parser rows anchored at their
        // own workspace path and byte span. They are parser evidence, not
        // semantic resolution, so they keep a dedicated result domain instead
        // of borrowing a structural one.
        DetailedCodeQueryDomain::DependencyEvidence => Some(MatchResultDomain::DependencyEvidence),
        DetailedCodeQueryDomain::ConfigurationFact => Some(MatchResultDomain::ConfigurationFact),
        // A cross-domain row is anchored at an exact position and carries
        // both input identities, so it keeps its own result domain (#3284).
        DetailedCodeQueryDomain::CrossDomain => Some(MatchResultDomain::CrossDomain),
        DetailedCodeQueryDomain::ReferenceEdge => Some(MatchResultDomain::ReferenceEdge),
        DetailedCodeQueryDomain::QualifiedPath => Some(MatchResultDomain::QualifiedPath),
        DetailedCodeQueryDomain::PathSegment => Some(MatchResultDomain::PathSegment),
        // DecoratedParameter is a typed structural projection anchored at its
        // parameter node. Policy findings retain the existing structural
        // terminal shape so matched-value can bind the exact source span.
        DetailedCodeQueryDomain::DecoratedParameter => Some(MatchResultDomain::StructuralMatch),
        // Callable metrics are exact source-position rows when coverage is
        // exact; incomplete and unrecorded rows remain visible to the
        // selector-quality and query-completion paths.
        DetailedCodeQueryDomain::CallableMetrics => Some(MatchResultDomain::StructuralMatch),
        DetailedCodeQueryDomain::CppExpression => Some(MatchResultDomain::StructuralMatch),
        // This query-local source row is an exact anchor, but the policy
        // finding envelope remains the existing structural source shape.
        DetailedCodeQueryDomain::LiteralOccurrence => Some(MatchResultDomain::StructuralMatch),
        DetailedCodeQueryDomain::StateEvent
        | DetailedCodeQueryDomain::FlowRelation
        | DetailedCodeQueryDomain::ControlRelation
        | DetailedCodeQueryDomain::BranchRelation
        | DetailedCodeQueryDomain::ContractCase
        | DetailedCodeQueryDomain::ValueTransfer
        | DetailedCodeQueryDomain::GuardedPath
        | DetailedCodeQueryDomain::LoopRelation
        | DetailedCodeQueryDomain::FailureHandlerState
        | DetailedCodeQueryDomain::StatementReachability
        | DetailedCodeQueryDomain::PendingCleanupFlow
        | DetailedCodeQueryDomain::Guard
        | DetailedCodeQueryDomain::LockHeld
        | DetailedCodeQueryDomain::SourceSet
        | DetailedCodeQueryDomain::BuildTarget
        | DetailedCodeQueryDomain::FileTargetOwnership
        | DetailedCodeQueryDomain::TopologyEdge
        | DetailedCodeQueryDomain::BuildConfiguration
        | DetailedCodeQueryDomain::RewritePath
        | DetailedCodeQueryDomain::Procedure
        | DetailedCodeQueryDomain::ProgramPoint
        | DetailedCodeQueryDomain::ControlEdge
        | DetailedCodeQueryDomain::TypestateFinding
        | DetailedCodeQueryDomain::TypestateWitness
        | DetailedCodeQueryDomain::FlowEndpoint
        | DetailedCodeQueryDomain::FlowWitness
        | DetailedCodeQueryDomain::TaintFinding
        | DetailedCodeQueryDomain::ReceiverAnalysis
        | DetailedCodeQueryDomain::MemberTargetAnalysis
        | DetailedCodeQueryDomain::ReceiverOutcome
        | DetailedCodeQueryDomain::ReceiverEvidence
        | DetailedCodeQueryDomain::PointsToCandidate
        | DetailedCodeQueryDomain::CallShape
        | DetailedCodeQueryDomain::CallResult
        | DetailedCodeQueryDomain::CallArgumentGroup
        | DetailedCodeQueryDomain::CallArgument
        | DetailedCodeQueryDomain::CallBinding
        | DetailedCodeQueryDomain::CallEffect
        | DetailedCodeQueryDomain::CallResultContract
        | DetailedCodeQueryDomain::CallResultObligation
        | DetailedCodeQueryDomain::ResultContractUse
        | DetailedCodeQueryDomain::ResultContractFailureUse
        | DetailedCodeQueryDomain::ResultSubjectUse
        | DetailedCodeQueryDomain::NilnessOperation
        | DetailedCodeQueryDomain::SwitchCoverage
        | DetailedCodeQueryDomain::AssignmentRelation
        | DetailedCodeQueryDomain::ClassSetRow
        | DetailedCodeQueryDomain::AbsentMemberFinding
        | DetailedCodeQueryDomain::AbsentMemberWitness
        | DetailedCodeQueryDomain::DetachedTaskTransfer
        | DetailedCodeQueryDomain::ProcedureEffect
        | DetailedCodeQueryDomain::CallableSignature
        | DetailedCodeQueryDomain::SignatureParameter
        | DetailedCodeQueryDomain::CallableApplicability
        | DetailedCodeQueryDomain::OverloadSelection
        | DetailedCodeQueryDomain::MemberSelection
        | DetailedCodeQueryDomain::CandidateHop
        | DetailedCodeQueryDomain::DispatchOutcome
        | DetailedCodeQueryDomain::DispatchTarget
        | DetailedCodeQueryDomain::MemberFamily
        | DetailedCodeQueryDomain::MemberFamilyEdge
        | DetailedCodeQueryDomain::BindingInitializerCall
        | DetailedCodeQueryDomain::FieldWrite
        | DetailedCodeQueryDomain::FieldRead => None,
        DetailedCodeQueryDomain::PythonHierarchyFact => Some(MatchResultDomain::StructuralMatch),
    }
}

/// The identity of a row that selects a whole declaration, used in place of
/// its source slice and byte span.
///
/// A declaration row and a Python class-hierarchy fact both select the full
/// source range of a declaration, so its slice hash and byte span change with
/// every edit inside the body or above it, and an ignored finding came back
/// under a new id after an unrelated edit (#9084). The row's key already
/// names what the row is about without coordinates: a declaration's analyzer
/// id (language, path, kind and qualified name), or a hierarchy fact's own
/// digest over the class, fact kind, outcome, base position and spelling, and
/// endpoints. Anchoring on it keeps the id through body edits, while a rename
/// or a different base still changes it.
///
/// A dispatch target is selected by its site's source text and its target's
/// semantic locator. Its row id and root id are not position-free: they fold
/// the site's byte range, and the row id also folds the target's artifact
/// fingerprint, which a cache-identity lever token rotates with no change to
/// the code (#12029). The row's owner is the declaration enclosing the site,
/// and the strong anchor's occurrence ordinal tells equal sites in it apart.
fn declaration_selection_hash(evidence: &UnitRowEvidence) -> Option<SourceSliceHash> {
    if let DetailedCodeQueryKey::DispatchTarget { selection_key, .. } = &evidence.key {
        let mut hasher = Sha256::new();
        update_hash(&mut hasher, DECLARATION_SELECTION_DOMAIN);
        update_hash(&mut hasher, evidence.domain.label().as_bytes());
        match evidence.source_slice_sha256 {
            Some(slice) => {
                update_hash(&mut hasher, b"source-slice");
                update_hash(&mut hasher, &slice);
            }
            None => update_hash(&mut hasher, b"no-source-slice"),
        }
        update_hash(&mut hasher, selection_key.as_bytes());
        return Some(SourceSliceHash::from_bytes(hasher.finalize().into()));
    }
    let id = match &evidence.key {
        DetailedCodeQueryKey::Declaration {
            analyzer_id: Some(id),
            ..
        }
        | DetailedCodeQueryKey::PythonHierarchyFact { id, .. } => id,
        _ => return None,
    };
    let mut hasher = Sha256::new();
    update_hash(&mut hasher, DECLARATION_SELECTION_DOMAIN);
    update_hash(&mut hasher, evidence.domain.label().as_bytes());
    update_hash(&mut hasher, id.as_bytes());
    Some(SourceSliceHash::from_bytes(hasher.finalize().into()))
}

/// The opaque identity of a finding with no strong anchor: the row's digest,
/// separated from earlier rows with the same digest by its occurrence.
///
/// The first occurrence keeps the bare digest. Only a row whose digest omits
/// its coordinates -- a declaration selection -- can repeat one, for example
/// a Python class defined twice under one name in one file.
fn weak_finding_key(digest: [u8; 32], occurrence: u32) -> OpaqueFindingKey {
    let digest: [u8; 32] = if occurrence == 0 {
        digest
    } else {
        let mut hasher = Sha256::new();
        update_hash(&mut hasher, &digest);
        update_hash(&mut hasher, &occurrence.to_be_bytes());
        hasher.finalize().into()
    };
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut encoded, "{byte:02x}").expect("writing to String is infallible");
    }
    OpaqueFindingKey::try_new("code-query", encoded)
        .expect("a SHA-256 key and static namespace satisfy opaque-key bounds")
}

const STATEMENT_OCCURRENCE_DOMAIN: &[u8] = b"bifrost-policy-statement-occurrence/v1";

/// The source hash of a statement that has `occurrence` earlier byte-identical
/// statements in its file. The result is a hash of a different domain, so the
/// old recipe, which ranked only the reported rows, never produces it.
fn statement_occurrence_source_hash(
    source_hash: SourceSliceHash,
    occurrence: u32,
) -> SourceSliceHash {
    let mut hasher = Sha256::new();
    update_hash(&mut hasher, STATEMENT_OCCURRENCE_DOMAIN);
    update_hash(&mut hasher, source_hash.as_bytes());
    update_hash(&mut hasher, &occurrence.to_be_bytes());
    SourceSliceHash::from_bytes(hasher.finalize().into())
}

/// The digest behind [`weak_finding_key`].
///
/// `path` is the normalized workspace-relative spelling the adapter already
/// derived, not a second rendering of the evidence file: a unit produced at
/// one workspace root is adapted at another, so the one spelling that is the
/// same in both is the only sound input to a pinned finding identity.
fn weak_finding_digest(
    evidence: &UnitRowEvidence,
    path: &WorkspaceRelativePath,
    declaration_selection: Option<SourceSliceHash>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    update_hash(&mut hasher, WEAK_KEY_DOMAIN);
    // The registry's own label, never a second copy of it: this byte
    // sequence is inside a pinned finding identity, so a divergent
    // duplicate would silently change every finding id (issue #2498).
    update_hash(&mut hasher, evidence.domain.label().as_bytes());
    update_hash(&mut hasher, path.as_str().as_bytes());
    if let Some(selection) = declaration_selection {
        update_hash(&mut hasher, selection.as_bytes());
        return hasher.finalize().into();
    }
    if let Some(span) = &evidence.byte_span {
        update_hash(&mut hasher, &span.start.to_be_bytes());
        update_hash(&mut hasher, &span.end.to_be_bytes());
    }
    match &evidence.key {
        DetailedCodeQueryKey::StructuralMatch { kind, analyzer_id } => {
            update_hash(&mut hasher, kind.as_bytes());
            update_optional_hash(&mut hasher, analyzer_id.as_deref());
        }
        DetailedCodeQueryKey::Declaration {
            kind,
            fq_name,
            analyzer_id,
        } => {
            update_hash(&mut hasher, kind.as_bytes());
            update_hash(&mut hasher, fq_name.as_bytes());
            update_optional_hash(&mut hasher, analyzer_id.as_deref());
        }
        DetailedCodeQueryKey::Procedure { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::TaintFinding { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::JsxAttributeValue { id, ast_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, ast_id.as_bytes());
        }
        DetailedCodeQueryKey::FieldWriteValue {
            id,
            assignment_ast_id,
            rhs_ast_id,
            receiver_identity_id,
            member_target_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, assignment_ast_id.as_bytes());
            update_hash(&mut hasher, rhs_ast_id.as_bytes());
            update_hash(&mut hasher, receiver_identity_id.as_bytes());
            update_hash(&mut hasher, member_target_id.as_bytes());
        }
        DetailedCodeQueryKey::RuntimeKeyedReadValue { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::PythonRuleFact { id, relation } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, relation.as_bytes());
        }
        DetailedCodeQueryKey::RustMarkerImpl { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::RustPointerFinding { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::DependencyEvidence { id, .. } => {
            update_hash(&mut hasher, id.as_bytes())
        }
        DetailedCodeQueryKey::ConfigurationFact { id, fact_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, fact_id.as_bytes());
        }
        DetailedCodeQueryKey::CrossDomain {
            id,
            code_id,
            configuration_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, code_id.as_deref());
            update_optional_hash(&mut hasher, configuration_id.as_deref());
        }
        DetailedCodeQueryKey::ProgramPoint { id, procedure_id }
        | DetailedCodeQueryKey::ControlEdge { id, procedure_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
        }
        DetailedCodeQueryKey::TypestateFinding { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::TypestateWitness { id, finding_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, finding_id.as_bytes());
        }
        DetailedCodeQueryKey::FlowEndpoint { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::FlowWitness { id, endpoint_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, endpoint_id.as_bytes());
        }
        DetailedCodeQueryKey::PointsToCandidate { id, site_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::File => {}
        DetailedCodeQueryKey::Occurrence { id, ast_id, role } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, ast_id.as_bytes());
            update_hash(&mut hasher, role.as_bytes());
        }
        DetailedCodeQueryKey::LexicalScope { id, ast_id, index } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, ast_id.as_deref());
            update_hash(&mut hasher, &index.to_be_bytes());
        }
        DetailedCodeQueryKey::Binding { id, ast_id, name } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, ast_id.as_deref());
            update_hash(&mut hasher, name.as_bytes());
        }
        DetailedCodeQueryKey::ResolutionCandidate {
            id,
            ast_id,
            ordinal,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, ast_id.as_bytes());
            update_hash(&mut hasher, &ordinal.to_be_bytes());
        }
        DetailedCodeQueryKey::GenerationSite { id, ast_id, kind } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, ast_id.as_deref());
            update_hash(&mut hasher, kind.as_bytes());
        }
        DetailedCodeQueryKey::Export {
            id,
            form,
            exported_name,
            local_definition,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, form.as_bytes());
            update_hash(&mut hasher, exported_name.as_bytes());
            match local_definition {
                None => update_hash(&mut hasher, b"no_local_definition"),
                Some(DetailedCodeQueryExportLocalDefinition::Undefined) => {
                    update_hash(&mut hasher, b"undefined")
                }
                Some(DetailedCodeQueryExportLocalDefinition::Unknown) => {
                    update_hash(&mut hasher, b"unknown")
                }
                Some(DetailedCodeQueryExportLocalDefinition::Defined {
                    binding_name,
                    binding_kind,
                    start_byte,
                    end_byte,
                    range,
                }) => {
                    update_hash(&mut hasher, b"defined");
                    update_hash(&mut hasher, binding_name.as_bytes());
                    update_hash(&mut hasher, binding_kind.as_bytes());
                    update_hash(&mut hasher, &start_byte.to_be_bytes());
                    update_hash(&mut hasher, &end_byte.to_be_bytes());
                    update_hash(&mut hasher, &range.start_line.to_be_bytes());
                    update_hash(&mut hasher, &range.start_column.to_be_bytes());
                    update_hash(&mut hasher, &range.end_line.to_be_bytes());
                    update_hash(&mut hasher, &range.end_column.to_be_bytes());
                }
            }
        }
        DetailedCodeQueryKey::DeclarationState {
            id,
            fq_name,
            origin,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, fq_name.as_bytes());
            update_hash(&mut hasher, origin.as_bytes());
        }
        DetailedCodeQueryKey::ReferenceEdge {
            id,
            ast_id,
            target_fq_name,
            provenance,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, ast_id.as_deref());
            update_hash(&mut hasher, target_fq_name.as_bytes());
            update_hash(&mut hasher, provenance.as_bytes());
        }
        DetailedCodeQueryKey::StateEvent {
            id,
            ast_id,
            procedure_id,
            event_class,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, ast_id.as_deref());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, event_class.as_bytes());
        }
        DetailedCodeQueryKey::FlowRelation {
            id,
            procedure_id,
            relation,
            certainty,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, relation.as_bytes());
            update_hash(&mut hasher, certainty.as_bytes());
        }
        DetailedCodeQueryKey::ControlRelation {
            id,
            procedure_id,
            relation,
            certainty,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, relation.as_bytes());
            update_hash(&mut hasher, certainty.as_bytes());
        }
        DetailedCodeQueryKey::BranchRelation {
            id,
            owner_id,
            relation,
            verdict,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, owner_id.as_bytes());
            update_hash(&mut hasher, relation.as_bytes());
            update_hash(&mut hasher, verdict.as_bytes());
        }
        DetailedCodeQueryKey::FailureHandlerState {
            id,
            catch_ast_id,
            verdict,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, catch_ast_id.as_bytes());
            update_hash(&mut hasher, verdict.as_bytes());
        }
        DetailedCodeQueryKey::LockHeld {
            id,
            procedure_id,
            hold,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, hold.as_bytes());
        }
        DetailedCodeQueryKey::Guard {
            id,
            procedure_id,
            point_id,
            predicate,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, point_id.as_bytes());
            update_hash(&mut hasher, predicate.as_bytes());
        }
        DetailedCodeQueryKey::SourceSet { id, name }
        | DetailedCodeQueryKey::BuildTarget { id, name } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, name.as_bytes());
        }
        DetailedCodeQueryKey::FileTargetOwnership { path, target_id } => {
            update_hash(&mut hasher, path.as_bytes());
            update_hash(&mut hasher, target_id.as_bytes());
        }
        DetailedCodeQueryKey::TopologyEdge {
            id,
            from_name,
            to_name,
            scope,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, from_name.as_bytes());
            update_hash(&mut hasher, to_name.as_bytes());
            update_hash(&mut hasher, scope.as_bytes());
        }
        DetailedCodeQueryKey::BuildConfiguration {
            id,
            configuration_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, configuration_id.as_bytes());
        }
        DetailedCodeQueryKey::RewritePath {
            id,
            domain,
            origin_specifier,
            outcome,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, domain.as_bytes());
            update_hash(&mut hasher, origin_specifier.as_bytes());
            update_hash(&mut hasher, outcome.as_bytes());
        }
        DetailedCodeQueryKey::QualifiedPath { id, ast_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, ast_id.as_bytes());
        }
        DetailedCodeQueryKey::PathSegment {
            id,
            ast_id,
            ordinal,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, ast_id.as_deref());
            update_hash(&mut hasher, &ordinal.to_be_bytes());
        }
        DetailedCodeQueryKey::ReferenceSite {
            target_id,
            target_fq_name,
        } => {
            update_optional_hash(&mut hasher, target_id.as_deref());
            update_hash(&mut hasher, target_fq_name.as_bytes());
        }
        DetailedCodeQueryKey::CallSite {
            site_id,
            caller_fq_name,
            callee_fq_name,
        } => {
            update_optional_hash(&mut hasher, site_id.as_deref());
            update_hash(&mut hasher, caller_fq_name.as_bytes());
            update_hash(&mut hasher, callee_fq_name.as_bytes());
        }
        DetailedCodeQueryKey::ExpressionSite {
            input_kind,
            parameter_index,
            parameter_name,
        } => {
            update_hash(&mut hasher, input_kind.as_bytes());
            update_optional_hash(
                &mut hasher,
                parameter_index
                    .as_ref()
                    .map(|index| index.to_string())
                    .as_deref(),
            );
            update_optional_hash(&mut hasher, parameter_name.as_deref());
        }
        DetailedCodeQueryKey::ReceiverAnalysis {
            analysis_kind,
            outcome,
            capture,
        } => {
            update_hash(&mut hasher, analysis_kind.as_bytes());
            update_hash(&mut hasher, outcome.as_bytes());
            update_optional_hash(&mut hasher, capture.as_deref());
        }
        DetailedCodeQueryKey::MemberTargetAnalysis { site_id } => {
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::ReceiverOutcome { id, site_id }
        | DetailedCodeQueryKey::ReceiverEvidence { id, site_id }
        | DetailedCodeQueryKey::CallShape { id, site_id }
        | DetailedCodeQueryKey::CallResult { id, site_id }
        | DetailedCodeQueryKey::CallArgumentGroup { id, site_id }
        | DetailedCodeQueryKey::CallBinding { id, site_id }
        | DetailedCodeQueryKey::CallEffect { id, site_id }
        | DetailedCodeQueryKey::CallResultContract { id, site_id }
        | DetailedCodeQueryKey::CallResultObligation { id, site_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::ResultContractUse { id, acquisition_id }
        | DetailedCodeQueryKey::ResultContractFailureUse { id, acquisition_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, acquisition_id.as_bytes());
        }
        DetailedCodeQueryKey::NilnessOperation { id, procedure_id }
        | DetailedCodeQueryKey::SwitchCoverage { id, procedure_id }
        | DetailedCodeQueryKey::AssignmentRelation { id, procedure_id }
        | DetailedCodeQueryKey::LoopRelation { id, procedure_id }
        | DetailedCodeQueryKey::StatementReachability { id, procedure_id }
        | DetailedCodeQueryKey::PendingCleanupFlow { id, procedure_id }
        | DetailedCodeQueryKey::DetachedTaskTransfer { id, procedure_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
        }
        DetailedCodeQueryKey::ClassSetRow { id }
        | DetailedCodeQueryKey::GuardedPath { path_id: id }
        | DetailedCodeQueryKey::ContractCase { case_id: id }
        | DetailedCodeQueryKey::ValueTransfer { transfer_id: id }
        | DetailedCodeQueryKey::ResultSubjectUse { id }
        | DetailedCodeQueryKey::AbsentMemberFinding { id }
        | DetailedCodeQueryKey::Directive { id }
        | DetailedCodeQueryKey::CppExpression { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::AbsentMemberWitness { id, finding_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, finding_id.as_bytes());
        }
        DetailedCodeQueryKey::FieldWrite {
            id,
            procedure_id,
            program_point_id,
        }
        | DetailedCodeQueryKey::FieldRead {
            id,
            procedure_id,
            program_point_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, program_point_id.as_bytes());
        }
        DetailedCodeQueryKey::BindingInitializerCall {
            id,
            establishment_event_id,
            site_ast_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, establishment_event_id.as_bytes());
            update_hash(&mut hasher, site_ast_id.as_bytes());
        }
        DetailedCodeQueryKey::ProcedureEffect {
            id,
            procedure_id,
            site_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, procedure_id.as_bytes());
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::CallableApplicability { id, site_ast_id }
        | DetailedCodeQueryKey::OverloadSelection { id, site_ast_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, site_ast_id.as_bytes());
        }
        DetailedCodeQueryKey::CallableSignature {
            id,
            declaration_id,
            site_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, declaration_id.as_bytes());
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::LiteralOccurrence { id } => {
            update_hash(&mut hasher, id.as_bytes());
        }
        DetailedCodeQueryKey::CallableMetrics {
            id,
            callable_id,
            site_id,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_optional_hash(&mut hasher, callable_id.as_deref());
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::SignatureParameter { id, signature_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, signature_id.as_bytes());
        }
        DetailedCodeQueryKey::DecoratedParameter { id, parameter_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, parameter_id.as_bytes());
        }
        DetailedCodeQueryKey::CallArgument { id, group_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, group_id.as_bytes());
        }
        DetailedCodeQueryKey::MemberSelection { id, site_ast_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, site_ast_id.as_bytes());
        }
        DetailedCodeQueryKey::CandidateHop {
            id,
            candidate_id,
            hop,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, candidate_id.as_bytes());
            update_hash(&mut hasher, &hop.to_le_bytes());
        }
        DetailedCodeQueryKey::DispatchOutcome { id, site_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, site_id.as_bytes());
        }
        DetailedCodeQueryKey::DispatchTarget {
            id,
            site_id,
            ordinal,
            root_id,
            selection_key: _,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, site_id.as_bytes());
            update_hash(&mut hasher, &ordinal.to_le_bytes());
            update_hash(&mut hasher, root_id.as_bytes());
        }
        DetailedCodeQueryKey::MemberFamily { id, member_id } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, member_id.as_bytes());
        }
        DetailedCodeQueryKey::MemberFamilyEdge {
            id,
            member_id,
            ordinal,
        } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, member_id.as_bytes());
            update_hash(&mut hasher, &ordinal.to_le_bytes());
        }
        DetailedCodeQueryKey::PythonHierarchyFact { id, root_id, .. } => {
            update_hash(&mut hasher, id.as_bytes());
            update_hash(&mut hasher, root_id.as_bytes());
        }
    }
    hasher.finalize().into()
}

fn update_optional_hash(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            update_hash(hasher, b"some");
            update_hash(hasher, value.as_bytes());
        }
        None => update_hash(hasher, b"none"),
    }
}

fn certainty_reasons(
    diagnostics: &[CodeQueryDiagnostic],
    provenance: &[UnitRowProvenance],
    provenance_truncated: bool,
) -> Vec<CertaintyReason> {
    let mut reasons = diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic.impact == CodeQueryDiagnosticImpact::Advisory
                && matches!(
                    diagnostic.code,
                    CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous
                        | CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous
                        | CodeQueryDiagnosticCode::UsesTargetsAmbiguous
                )
        })
        .filter(|diagnostic| {
            if provenance_truncated || provenance.is_empty() {
                return true;
            }
            let branch_matches =
                |trace: &&UnitRowProvenance| trace.branch.starts_with(&diagnostic.branch);
            if diagnostic.ambiguity_sites.is_empty() {
                return diagnostic.branch.is_empty()
                    || provenance.iter().any(|trace| branch_matches(&trace));
            }
            provenance.iter().filter(branch_matches).any(|trace| {
                std::iter::once(&trace.seed)
                    .chain(
                        trace.steps.iter().flat_map(|step| {
                            std::iter::once(&step.result).chain(step.via.as_ref())
                        }),
                    )
                    .any(|reference| {
                        diagnostic
                            .ambiguity_sites
                            .iter()
                            .any(|site| ambiguity_site_matches(site, reference))
                    })
            })
        })
        .filter_map(|diagnostic| CertaintyReason::analyzer_ambiguity(diagnostic.code.as_str()).ok())
        .collect::<Vec<_>>();
    reasons.sort();
    reasons.dedup();
    reasons
}

fn ambiguity_site_matches(site: &CodeQueryAmbiguitySite, reference: &UnitRowProvenanceRef) -> bool {
    if reference.rel_path.as_ref() != site.path {
        return false;
    }
    let spans = site
        .start_byte
        .zip(site.end_byte)
        .zip(reference.byte_span.as_ref());
    let overlaps =
        || spans.is_some_and(|((start, end), span)| span.start < end && start < span.end);
    match site.owner_fq_name.as_deref() {
        Some(owner) => match (&reference.domain, &reference.key) {
            (
                DetailedCodeQueryDomain::Declaration,
                DetailedCodeQueryKey::Declaration { fq_name, .. },
            ) => {
                fq_name == owner
                    && spans
                        .is_none_or(|((start, end), span)| span.start <= start && end <= span.end)
            }
            (DetailedCodeQueryDomain::CallSite, _) => overlaps(),
            _ => false,
        },
        None => site.start_byte.is_none() || overlaps(),
    }
}

/// A query's truncation already reaches its completion as named codes
/// (`code_query_completion` refuses a truncation without one), so the
/// completion alone decides the reasons.
pub(super) fn incomplete_reasons(completion: &CodeQueryCompletion) -> Vec<PolicyIncompleteReason> {
    match completion {
        CodeQueryCompletion::Incomplete { codes } => {
            codes.iter().map(incomplete_reason_for_code).collect()
        }
        CodeQueryCompletion::Cancelled => vec![PolicyIncompleteReason::Cancelled],
        CodeQueryCompletion::Complete
        | CodeQueryCompletion::ProvenSubset { .. }
        | CodeQueryCompletion::Invalid { .. } => Vec::new(),
    }
}

fn failure_reasons(completion: &CodeQueryCompletion) -> Vec<PolicyFailureReason> {
    match completion {
        CodeQueryCompletion::Invalid { .. } => vec![PolicyFailureReason::InvalidExecutionPlan],
        CodeQueryCompletion::Complete
        | CodeQueryCompletion::ProvenSubset { .. }
        | CodeQueryCompletion::Incomplete { .. }
        | CodeQueryCompletion::Cancelled => Vec::new(),
    }
}

pub(super) fn incomplete_reason_for_code(code: &CodeQueryDiagnosticCode) -> PolicyIncompleteReason {
    match code {
        CodeQueryDiagnosticCode::PolicyDeclaredProvenSubset => PolicyIncompleteReason::PartialDiscovery,
        CodeQueryDiagnosticCode::Cancelled => PolicyIncompleteReason::Cancelled,
        CodeQueryDiagnosticCode::UnsupportedStructuralFeature
        | CodeQueryDiagnosticCode::QualifyingTypeUnresolved
        | CodeQueryDiagnosticCode::MissingStructuralAdapter
        | CodeQueryDiagnosticCode::UnsupportedImportAnalysis
        | CodeQueryDiagnosticCode::DynamicImportTarget
        | CodeQueryDiagnosticCode::SemanticWorkspaceRequired
        | CodeQueryDiagnosticCode::SemanticCapabilityUnsupported
        | CodeQueryDiagnosticCode::TypestateCapabilityUnsupported
        | CodeQueryDiagnosticCode::ValueFlowCapabilityUnsupported
        | CodeQueryDiagnosticCode::ReceiverAnalysisPartial
        | CodeQueryDiagnosticCode::UsesParserUnsupported
        | CodeQueryDiagnosticCode::OccurrenceRoleUnsupported
        | CodeQueryDiagnosticCode::OccurrenceResolutionIncomplete
        | CodeQueryDiagnosticCode::EnvironmentAxisUnsupported
        | CodeQueryDiagnosticCode::EnvironmentDerivationIncomplete
        | CodeQueryDiagnosticCode::EnvironmentBoundedWorkLimit
        | CodeQueryDiagnosticCode::MaterializationAxisUnsupported
        | CodeQueryDiagnosticCode::MaterializationDerivationIncomplete
        | CodeQueryDiagnosticCode::ResolutionTraceIncomplete
        | CodeQueryDiagnosticCode::PythonHierarchyDerivationIncomplete
        | CodeQueryDiagnosticCode::EdgeAxisUnsupported
        | CodeQueryDiagnosticCode::EdgeDerivationIncomplete
        | CodeQueryDiagnosticCode::FlowStateAxisUnsupported
        | CodeQueryDiagnosticCode::FlowStateDerivationIncomplete
        | CodeQueryDiagnosticCode::RewriteDomainUnsupported
        | CodeQueryDiagnosticCode::RewritePathDerivationIncomplete
        | CodeQueryDiagnosticCode::ControlRelationDerivationIncomplete
        | CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
        // Syntax recovery may have removed a selected node, and no budget
        // recovers a node the parse never produced (#3777).
        | CodeQueryDiagnosticCode::RecoveredSyntaxIncomplete
        // An owner's parameter or member list was not certified complete
        // (recovery, a child without a fact, a conditional region, a partial
        // type), so a failed role match cannot be a proven absence (#9613).
        | CodeQueryDiagnosticCode::StructuralRoleCoverageIncomplete
        | CodeQueryDiagnosticCode::LoopRelationDerivationIncomplete
        | CodeQueryDiagnosticCode::FailureHandlerDerivationIncomplete
        | CodeQueryDiagnosticCode::StatementReachabilityDerivationIncomplete
        | CodeQueryDiagnosticCode::PendingCleanupFlowDerivationIncomplete
        | CodeQueryDiagnosticCode::ControlRelationExitPartitionPartial
        // The build model behind a topology row could not be read in full, or
        // no provider answers the axis at all. Either way the absence of a row
        // is not evidence of an absent declaration (#2448).
        | CodeQueryDiagnosticCode::TopologyDerivationIncomplete
        | CodeQueryDiagnosticCode::TopologyOwnershipAmbiguous
        // A cross-domain binding the resolver did not prove, or a key
        // expression with no structured decoder, hides a correlation that no
        // larger budget would recover (#3284).
        | CodeQueryDiagnosticCode::CrossDomainBindingUnproven
        | CodeQueryDiagnosticCode::CrossDomainKeyUnsupported
        | CodeQueryDiagnosticCode::IdentityAxisUnsupported
        | CodeQueryDiagnosticCode::PathDerivationIncomplete
        // An effect derivation that could not establish every callee is a
        // capability gap, not a budget one: the missing fact is a model or a
        // resolution, and no larger bound would recover it (#2437).
        | CodeQueryDiagnosticCode::EffectDerivationIncomplete
        // A call shape the language's lowering could not read suppresses every
        // row family derived from it -- argument groups, arguments, bindings.
        // No larger budget recovers those rows, so the gap is a capability one,
        // and it is the same reason a plan that binds the shape row itself
        // already reports (#1949).
        | CodeQueryDiagnosticCode::CallShapeCoverageIncomplete
        | CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
        | CodeQueryDiagnosticCode::ResultObligationDerivationIncomplete => {
            PolicyIncompleteReason::CapabilityIncomplete
        }
        CodeQueryDiagnosticCode::OccurrenceRowBudgetExhausted
        | CodeQueryDiagnosticCode::EnvironmentRowBudgetExhausted
        | CodeQueryDiagnosticCode::MaterializationRowBudgetExhausted
        | CodeQueryDiagnosticCode::EffectBudgetExhausted => {
            PolicyIncompleteReason::PipelineRowBudget
        }
        CodeQueryDiagnosticCode::RenderedCapturesTruncated
        | CodeQueryDiagnosticCode::PresentationRowsRefused
        | CodeQueryDiagnosticCode::PresentationOwnerUnavailable => {
            PolicyIncompleteReason::ReportRetentionBudget
        }
        CodeQueryDiagnosticCode::ReferenceSourceBytesTruncated => {
            PolicyIncompleteReason::SourceByteBudget
        }
        CodeQueryDiagnosticCode::ReferenceCandidateFilesTruncated => {
            PolicyIncompleteReason::ScannedFileBudget
        }
        CodeQueryDiagnosticCode::CallRelationBudgetExhausted
        | CodeQueryDiagnosticCode::CallRelationCandidateLimit
        | CodeQueryDiagnosticCode::ReferenceCandidatesOmitted
        | CodeQueryDiagnosticCode::ReferenceCallsiteLimit
        | CodeQueryDiagnosticCode::UsesCandidateLimit => {
            PolicyIncompleteReason::ReferenceCandidateBudget
        }
        CodeQueryDiagnosticCode::UsesCandidateUnavailable => PolicyIncompleteReason::UsesCandidateUnavailable,
        CodeQueryDiagnosticCode::UsesCandidateIncomplete => PolicyIncompleteReason::UsesCandidateIncomplete,
        CodeQueryDiagnosticCode::UsesCandidateUnresolved => PolicyIncompleteReason::UsesCandidateUnresolved,
        CodeQueryDiagnosticCode::UsesInverseUnconfirmed => PolicyIncompleteReason::UsesInverseUnconfirmed,
        CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable
        | CodeQueryDiagnosticCode::UsesTargetRangeUnavailable => PolicyIncompleteReason::UsesSourceUnavailable,
        CodeQueryDiagnosticCode::UsesReferenceProjectionMissing
        | CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing => PolicyIncompleteReason::UsesProjectionMissing,
        CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted => {
            PolicyIncompleteReason::ExecutionMemoryBudget
        }
        CodeQueryDiagnosticCode::PipelineBudgetExhausted => {
            PolicyIncompleteReason::PipelineRowBudget
        }
        CodeQueryDiagnosticCode::ImportGraphBudgetExhausted => {
            PolicyIncompleteReason::ImportGraphBudget
        }
        CodeQueryDiagnosticCode::ResultLimitReached => PolicyIncompleteReason::QueryResultLimit,
        CodeQueryDiagnosticCode::HierarchyIncomplete
        | CodeQueryDiagnosticCode::SemanticResultsOmitted
        // A source admission refused was never searched; the policy saw only
        // part of its scope (#14646).
        | CodeQueryDiagnosticCode::SourceAdmissionRefused
        | CodeQueryDiagnosticCode::SemanticAnalysisPartial
        | CodeQueryDiagnosticCode::ModelTypeIdConflict
        | CodeQueryDiagnosticCode::CallBindingDispatchPartial
        | CodeQueryDiagnosticCode::CallBindingSelectorRejected
        | CodeQueryDiagnosticCode::SemanticBudgetExhausted
        | CodeQueryDiagnosticCode::SemanticProviderFailed
        | CodeQueryDiagnosticCode::SemanticPackAcquisitionPending
        | CodeQueryDiagnosticCode::SemanticPackActivationFailed
        | CodeQueryDiagnosticCode::UnresolvedProtocolReference
        | CodeQueryDiagnosticCode::TypestateRegistrationStale
        | CodeQueryDiagnosticCode::TypestateHandleStale
        | CodeQueryDiagnosticCode::TypestateRootMismatch
        | CodeQueryDiagnosticCode::TypestateAnalysisPartial
        | CodeQueryDiagnosticCode::TypestateProviderFailed
        | CodeQueryDiagnosticCode::TypestateBindingPlanBudgetExhausted
        | CodeQueryDiagnosticCode::TypestateSolverBudgetExhausted
        | CodeQueryDiagnosticCode::TypestateFindingBudgetExhausted
        | CodeQueryDiagnosticCode::TypestateWitnessTruncated
        | CodeQueryDiagnosticCode::UnresolvedValueFlowPlanReference
        | CodeQueryDiagnosticCode::ValueFlowRegistrationStale
        | CodeQueryDiagnosticCode::ValueFlowHandleStale
        | CodeQueryDiagnosticCode::ValueFlowRootMismatch
        | CodeQueryDiagnosticCode::ValueFlowAnalysisPartial
        | CodeQueryDiagnosticCode::ValueFlowProviderFailed
        | CodeQueryDiagnosticCode::ValueFlowSolverBudgetExhausted
        | CodeQueryDiagnosticCode::ValueFlowWitnessTruncated
        | CodeQueryDiagnosticCode::TypeFlowWitnessTruncated
        | CodeQueryDiagnosticCode::TypeFlowWitnessUnavailable
        | CodeQueryDiagnosticCode::UnresolvedTaintResultReference
        | CodeQueryDiagnosticCode::TaintRegistrationStale
        | CodeQueryDiagnosticCode::TaintHandleStale
        | CodeQueryDiagnosticCode::TaintRootMismatch
        | CodeQueryDiagnosticCode::TaintPlanReportMismatch
        | CodeQueryDiagnosticCode::TaintProjectionFailed
        | CodeQueryDiagnosticCode::TaintFindingTruncated
        | CodeQueryDiagnosticCode::NoEnclosingProcedure
        | CodeQueryDiagnosticCode::ReceiverAnalysisFailed
        | CodeQueryDiagnosticCode::CallRelationParseFailed
        | CodeQueryDiagnosticCode::CallRelationCandidatesOmitted
        | CodeQueryDiagnosticCode::CallRelationAnalysisFailed
        | CodeQueryDiagnosticCode::ReferenceAnalysisFailed
        | CodeQueryDiagnosticCode::ReferenceKindUndecided
        | CodeQueryDiagnosticCode::EnclosingPatternUndecided
        | CodeQueryDiagnosticCode::IdenticalCapturesOpen
        | CodeQueryDiagnosticCode::MemberFormUndecided
        | CodeQueryDiagnosticCode::RowPredicateUndecided
        // One site's native resolution used its own allowance: the policy saw
        // an incomplete declaration, not an exhausted query budget (#16074).
        | CodeQueryDiagnosticCode::ResolutionBudgetExhausted
        | CodeQueryDiagnosticCode::ExecutionBudgetExhausted => {
            PolicyIncompleteReason::PartialDiscovery
        }
        CodeQueryDiagnosticCode::InvalidPlan
        // Advisory recovery never enters the incomplete-reason set, but the
        // diagnostic vocabulary still has one exhaustive reason projection.
        | CodeQueryDiagnosticCode::DerivedCacheRebuilt
        | CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous
        | CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous
        | CodeQueryDiagnosticCode::UsesTargetsAmbiguous
        | CodeQueryDiagnosticCode::WorkspaceSemanticModelsNotLoaded
        | CodeQueryDiagnosticCode::BroadQuery
        | CodeQueryDiagnosticCode::KindExcludedName
        | CodeQueryDiagnosticCode::WherePatternMatchedNoFiles
        | CodeQueryDiagnosticCode::SemanticIrStillPreparing
        | CodeQueryDiagnosticCode::SemanticIrNotPrepared
        | CodeQueryDiagnosticCode::StepProducedNoRows => PolicyIncompleteReason::PartialDiscovery,
        CodeQueryDiagnosticCode::JsxProjectionIncomplete => {
            PolicyIncompleteReason::PartialDiscovery
        }
        // A declared document that was not searched, produced no facts, or
        // only partly recovered leaves the correlation's configuration side
        // undiscovered (#3284). Ambiguity is advisory and never blocks a
        // verdict, but every code needs a reason.
        CodeQueryDiagnosticCode::CrossDomainDocumentIncomplete
        | CodeQueryDiagnosticCode::CrossDomainCorrelationAmbiguous => {
            PolicyIncompleteReason::PartialDiscovery
        }
    }
}

fn query_diagnostic_presentation(
    impact: CodeQueryDiagnosticImpact,
) -> (PolicyDiagnosticSeverity, PolicyDiagnosticImpact) {
    match impact {
        CodeQueryDiagnosticImpact::Advisory => (
            PolicyDiagnosticSeverity::Note,
            PolicyDiagnosticImpact::Advisory,
        ),
        CodeQueryDiagnosticImpact::DeclaredNonExhaustive => (
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::DeclaredNonExhaustive,
        ),
        CodeQueryDiagnosticImpact::Incomplete => (
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
        ),
        CodeQueryDiagnosticImpact::Invalid => (
            PolicyDiagnosticSeverity::Error,
            PolicyDiagnosticImpact::RunFailed,
        ),
    }
}

fn adapt_query_diagnostic(
    diagnostic: &CodeQueryDiagnostic,
    origin_diagnostic: &CodeQueryDiagnostic,
    max_related: usize,
    causes: &mut PolicyDiagnostics,
) -> Result<PolicyDiagnostic, ReportValueError> {
    let (severity, impact) = query_diagnostic_presentation(diagnostic.impact);
    let code = PolicyDiagnosticCode::CodeQuery {
        code: if diagnostic.code == CodeQueryDiagnosticCode::TypestateAnalysisPartial {
            crate::finding::PolicyCodeQueryDiagnostic::TypestatePartial {
                scope: crate::finding::TypestatePartialScope::Evaluation,
            }
        } else {
            diagnostic.code.try_into()?
        },
    };
    causes.record_query_diagnostic(origin_diagnostic, impact);
    let primary = diagnostic
        .source
        .as_ref()
        .map(|source| {
            let path = WorkspaceRelativePath::new(&source.path)
                .map_err(|_| ReportValueError::InvalidWorkspacePath)?;
            policy_span_location(path, &(source.start_byte..source.end_byte), source.range)
                .map_err(|_| ReportValueError::ResultLocationMustHaveSpan)
        })
        .transpose()?;
    let related = diagnostic
        .related
        .iter()
        .take(max_related)
        .map(|related| {
            let source = &related.source;
            let path = WorkspaceRelativePath::new(&source.path)
                .map_err(|_| ReportValueError::InvalidWorkspacePath)?;
            let location =
                policy_span_location(path, &(source.start_byte..source.end_byte), source.range)
                    .map_err(|_| ReportValueError::ResultLocationMustHaveSpan)?;
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Evidence,
                location,
                Vec::new(),
            )?
            .with_label(related.label.clone())
        })
        .collect::<Result<Vec<_>, ReportValueError>>()?;
    PolicyDiagnostic::try_new(
        code,
        severity,
        impact,
        diagnostic.message.as_str().to_owned(),
        primary,
        related,
        crate::RelatedLocationOmissions::Known(
            u64::try_from(diagnostic.related.len().saturating_sub(max_related)).unwrap_or(u64::MAX),
        ),
    )
    .map(|adapted| {
        adapted
            .with_exhausted_roots(diagnostic.exhausted_roots.clone())
            .with_execution_cause(diagnostic.incompleteness.execution_cause())
    })
}

fn internal_failure_diagnostic(message: &str) -> PolicyDiagnostic {
    // Bounded, not validated: an internal-failure explanation must never be
    // dropped for being too long (#2779).
    PolicyDiagnostic::new_bounded(
        PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticSeverity::Error,
        PolicyDiagnosticImpact::RunFailed,
        message,
    )
    .with_policy_execution_cause(crate::finding::PolicyDiagnosticExecutionCause::Other)
}

fn failed_before_execution(
    reason: PolicyFailureReason,
    message: &str,
    budget: &PolicyBudget,
) -> EvaluatedMatchPolicy {
    let retain_diagnostic = budget.max_diagnostics() > 0;
    let mut diagnostics: PolicyDiagnostics = vec![internal_failure_diagnostic(message)].into();
    if !retain_diagnostic {
        diagnostics.clear();
    }
    EvaluatedMatchPolicy {
        candidates: Vec::new(),
        completion: PolicyRunCompletion::Failed {
            reasons: vec![reason],
        },
        diagnostics,
        diagnostics_truncated: !retain_diagnostic,
        work: work_report(CodeQueryExecutionWork::default(), 0, 0),
    }
}

fn work_report(
    work: CodeQueryExecutionWork,
    retained_findings: usize,
    omitted_findings_lower_bound: u64,
) -> PolicyWorkReport {
    work_report_with_metrics(
        work,
        retained_findings,
        omitted_findings_lower_bound,
        Vec::new(),
    )
}

fn work_report_with_metrics(
    work: CodeQueryExecutionWork,
    retained_findings: usize,
    omitted_findings_lower_bound: u64,
    mut metrics: Vec<PolicyWorkMetric>,
) -> PolicyWorkReport {
    super::finding::append_semantic_budget_metrics(
        &mut metrics,
        "query",
        work.semantic.cumulative,
        work.semantic.resident_peaks,
        work.semantic.root_work_peaks,
    );
    PolicyWorkReport::try_new(
        work.scanned_files,
        work.scanned_source_bytes,
        work.fact_nodes,
        work.pipeline_rows,
        work.examined_references,
        u64::try_from(retained_findings).expect("usize fits in u64 on supported targets"),
        omitted_findings_lower_bound,
        0,
        metrics,
    )
    .expect("the work metrics satisfy the work-report schema")
}

fn relational_work_report(
    work: CodeQueryExecutionWork,
    relational: super::relational::RelationalEvaluationWork,
    retained_findings: usize,
    omitted_findings_lower_bound: u64,
) -> PolicyWorkReport {
    let metrics = [
        (
            "assertion.relational_input_rows",
            PolicyWorkUnit::Rows,
            relational.input_rows,
        ),
        (
            "assertion.relational_materialized_rows",
            PolicyWorkUnit::Rows,
            relational.materialized_rows,
        ),
        (
            "assertion.relational_join_key_probes",
            PolicyWorkUnit::Count,
            relational.join_key_probes,
        ),
        (
            "assertion.relational_produced_groups",
            PolicyWorkUnit::Rows,
            relational.produced_groups,
        ),
        (
            "assertion.relational_assertion_checks",
            PolicyWorkUnit::Count,
            relational.assertion_checks,
        ),
    ]
    .into_iter()
    .map(|(name, unit, value)| {
        PolicyWorkMetric::try_new(name, unit, value)
            .expect("static relational work metric names are canonical")
    })
    .collect();
    work_report_with_metrics(
        work,
        retained_findings,
        omitted_findings_lower_bound,
        metrics,
    )
}

#[cfg(test)]
mod cvss_overlay_contract;
#[cfg(test)]
mod selected_gap_output_tests;
#[cfg(test)]
mod tests;

#[derive(Default)]
struct ProjectedCallPaths {
    witnesses: Vec<crate::finding::BoundedWitness>,
    witnesses_omitted: u64,
    related: Vec<RelatedPolicyLocation>,
}

fn call_path_location(
    location: &brokk_bifrost_rql_api::structural::results::CallPathLocation,
) -> Result<PolicySourceLocation, ()> {
    let range = &location.display_range;
    PolicySourceLocation::span_from_coordinates(
        workspace_relative_path(&location.rel_path)?,
        location.byte_span.start.try_into().map_err(|_| ())?,
        location.byte_span.end.try_into().map_err(|_| ())?,
        range.start_line.try_into().map_err(|_| ())?,
        range.start_column.try_into().map_err(|_| ())?,
        range.end_line.try_into().map_err(|_| ())?,
        range.end_column.try_into().map_err(|_| ())?,
    )
    .map_err(|_| ())
}

fn project_call_paths(
    evidence: Option<&brokk_bifrost_rql_api::structural::results::CallPathEvidence>,
    primary: &PolicySourceLocation,
    budget: &PolicyBudget,
) -> Result<ProjectedCallPaths, ()> {
    use crate::finding::{BoundedWitness, WitnessStep, WitnessStepKind};
    use crate::finding_identity::WitnessId;
    let mut output = ProjectedCallPaths::default();
    let Some(evidence) = evidence else {
        return Ok(output);
    };
    if !evidence.validate() {
        return Err(());
    }
    for path in &evidence.paths {
        let source = call_path_location(&path.source.location)?;
        let root = call_path_location(&path.primary_root)?;
        if &root != primary {
            return Err(());
        }
        let sink = call_path_location(&path.edges.last().ok_or(())?.call_site)?;
        output.related.push(
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::Source,
                source.clone(),
                Vec::new(),
            )
            .map_err(|_| ())?,
        );
        output.related.push(
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::CallTarget,
                sink.clone(),
                Vec::new(),
            )
            .map_err(|_| ())?,
        );
        if output.witnesses.len() >= budget.max_witnesses_per_finding() {
            output.witnesses_omitted = output.witnesses_omitted.saturating_add(1);
            continue;
        }
        let digest: [u8; 32] = Sha256::digest(serde_json::to_vec(path).map_err(|_| ())?).into();
        let hash = brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(&digest);
        let key = format!(
            "{:020}:{:020}:{hash}",
            path.source.location.byte_span.start,
            path.edges.last().ok_or(())?.call_site.byte_span.start
        );
        let id = WitnessId::try_new("call-reachability", key).map_err(|_| ())?;
        // A call written in a closure is a may-reach edge: a propagation step
        // at the closure, just before the call, says that the path does not
        // establish that the closure is invoked.
        let mut locations = vec![
            (
                WitnessStepKind::Source,
                source,
                WitnessStepKind::Source.label(),
            ),
            (
                WitnessStepKind::Propagation,
                root,
                WitnessStepKind::Propagation.label(),
            ),
        ];
        let last = path.edges.len() - 1;
        for (index, edge) in path.edges.iter().enumerate() {
            if let Some(closure) = &edge.via_closure {
                locations.push((
                    WitnessStepKind::Propagation,
                    call_path_location(closure)?,
                    "closure; its invocation is not established",
                ));
            }
            if index < last {
                locations.push((
                    WitnessStepKind::Call,
                    call_path_location(&edge.call_site)?,
                    WitnessStepKind::Call.label(),
                ));
            }
        }
        locations.push((
            WitnessStepKind::Violation,
            sink,
            WitnessStepKind::Violation.label(),
        ));
        let total = locations.len();
        let mut steps = Vec::new();
        for (kind, location, label) in locations.into_iter().take(budget.max_witness_steps()) {
            steps.push(
                WitnessStep::try_new(kind, Some(location), label, Vec::new()).map_err(|_| ())?,
            );
            let omitted = total.saturating_sub(steps.len());
            let candidate = BoundedWitness::try_new(
                id.clone(),
                steps.clone(),
                omitted > 0,
                omitted.try_into().map_err(|_| ())?,
            )
            .map_err(|_| ())?;
            if usize::try_from(candidate.retained_bytes()).unwrap_or(usize::MAX)
                > budget.max_witness_bytes()
            {
                steps.pop();
                break;
            }
        }
        if steps.is_empty() {
            output.witnesses_omitted = output.witnesses_omitted.saturating_add(1);
            continue;
        }
        let omitted = total.saturating_sub(steps.len());
        output.witnesses.push(
            BoundedWitness::try_new(id, steps, omitted > 0, omitted.try_into().map_err(|_| ())?)
                .map_err(|_| ())?,
        );
    }
    Ok(output)
}
