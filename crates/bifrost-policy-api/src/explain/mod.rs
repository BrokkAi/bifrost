//! Host-facing explanation requests and errors.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic::{
    WorkspaceRelativePath, WorkspaceRelativePathError,
};
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelOverlayStatus;
use serde::{Serialize, Serializer};

use crate::{
    NEAR_MISS_ADAPTER_ANALYSIS_TYPES, POLICY_EXPLANATION_FORMAT, POLICY_NEAR_MISS_FORMAT,
    PolicyAnalysisType, PolicyFindingId, PolicyId, PolicyIncompleteReason, PolicySemanticHash,
    PolicySourceLocation, WHY_ADAPTER_ANALYSIS_TYPES, WHY_NOT_ADAPTER_ANALYSIS_TYPES,
};

/// Which question an explanation answers.
///
/// # Additive vocabulary
///
/// `NearMiss` was added with the bounded near-miss ranking (issue 2500). It
/// never appears in a `bifrost_policy_explanation/v1` document -- a ranking is
/// the sibling `bifrost_policy_near_miss/v1` document -- so no previously
/// emitted explanation contains the new tag and the explanation format string
/// stays `v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplanationQuestion {
    /// Why does this finding exist? Projected from retained evidence only.
    Why,
    /// Why is this candidate not reported? Answered by bounded prefix
    /// re-execution of the policy selector.
    WhyNot,
    /// Which candidates came closest? Answered by a bounded ladder over the
    /// policy's own declared predicates.
    NearMiss,
}

impl ExplanationQuestion {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Why => "why",
            Self::WhyNot => "why_not",
            Self::NearMiss => "near_miss",
        }
    }
}

/// Bytes of a workspace generation. The analyzer's whole-workspace content
/// identity is a SHA-256 digest, and this is its whole width.
const GENERATION_BYTES: usize = 32;

/// Which workspace an explanation is about.
///
/// A `why` answer re-evaluates the policy and a `why-not` answer re-executes
/// bounded prefixes. Both read whatever the analyzer holds *now*, while the
/// finding identity or candidate position a caller asks about came from a
/// report produced over one exact workspace. Pinning the generation is how a
/// caller states which one, so a workspace that moved between the report and
/// the question is refused instead of silently answered about a different run
/// (issues 2439 and 2509).
///
/// The value is the analyzer's own whole-workspace content identity: a digest
/// over the analyzed file set, each language's analysis epoch, and the
/// analyzer configuration. It carries no absolute path and no process-local
/// counter, so it survives a process boundary and compares equal across two
/// byte-equal checkouts -- which is exactly what a CLI invocation, an MCP
/// request, and a library call need in order to mean the same thing by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExplanationGeneration([u8; GENERATION_BYTES]);

impl ExplanationGeneration {
    /// The generation `analyzer` is currently serving.
    ///
    /// `None` is an analyzer that attests no content identity at all. It is
    /// never a match: a request that pinned a generation cannot be shown to be
    /// about this workspace, so [`Self::require_current`] refuses it rather
    /// than answering under an unproven assumption.
    pub fn of(analyzer: &dyn IAnalyzer) -> Option<Self> {
        analyzer
            .workspace_content_identity()
            .map(|identity| Self(*identity.as_bytes()))
    }

    pub const fn as_bytes(&self) -> &[u8; GENERATION_BYTES] {
        &self.0
    }

    /// Refuse `requested` unless it is the generation `analyzer` serves.
    ///
    /// An absent request is today's contract and answers about whatever the
    /// analyzer holds; the caller simply did not ask for the guarantee.
    ///
    /// # Errors
    ///
    /// [`ExplainError::StaleWorkspaceGeneration`] when the pinned generation
    /// is not the analyzer's, including when the analyzer attests none.
    pub fn require_current(
        requested: Option<Self>,
        analyzer: &dyn IAnalyzer,
    ) -> Result<(), ExplainError> {
        let Some(requested) = requested else {
            return Ok(());
        };
        let current = Self::of(analyzer);
        if current == Some(requested) {
            return Ok(());
        }
        Err(ExplainError::StaleWorkspaceGeneration { requested, current })
    }
}

impl fmt::Display for ExplanationGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}

impl Serialize for ExplanationGeneration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

/// Why a spelling is not a workspace generation. The message is diagnostic
/// text for a caller that mistyped a flag or an argument; nothing parses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExplanationGenerationParseError;

impl fmt::Display for ExplanationGenerationParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "a workspace generation is {} lowercase hex characters",
            GENERATION_BYTES * 2
        )
    }
}

impl std::error::Error for ExplanationGenerationParseError {}

impl FromStr for ExplanationGeneration {
    type Err = ExplanationGenerationParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != GENERATION_BYTES * 2 {
            return Err(ExplanationGenerationParseError);
        }
        let mut bytes = [0u8; GENERATION_BYTES];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let pair = text
                .get(index * 2..index * 2 + 2)
                .ok_or(ExplanationGenerationParseError)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| ExplanationGenerationParseError)?;
        }
        // `from_str_radix` admits `+7f` and uppercase; the rendering is exactly
        // lowercase hex, so a value that does not round-trip is not one of ours.
        if Self(bytes).to_string() != text {
            return Err(ExplanationGenerationParseError);
        }
        Ok(Self(bytes))
    }
}

/// Which explicit bound could not accommodate even the mandatory root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplanationBudgetLimit {
    Nodes,
    Depth,
    RetainedBytes,
    PrefixExecutions,
    NearMissCandidates,
    NearMissExecutions,
}

impl ExplanationBudgetLimit {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Nodes => "max_nodes",
            Self::Depth => "max_depth",
            Self::RetainedBytes => "max_retained_bytes",
            Self::PrefixExecutions => "max_prefix_executions",
            Self::NearMissCandidates => "max_near_miss_candidates",
            Self::NearMissExecutions => "max_near_miss_executions",
        }
    }
}

/// Why an explanation could not be produced.
///
/// Every variant is a stated, recoverable condition. In particular, asking for
/// an explanation of a policy family whose adapter is not written yet is an
/// error value, never a panic (issue 2439).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplainError {
    /// The operation explicitly excludes semantic-model activation.
    ModelFree,
    /// No retained finding in the run carries this identity.
    FindingNotFound {
        finding: PolicyFindingId,
    },
    /// The request pinned a workspace generation this analyzer is not serving,
    /// so the answer would be about a different workspace than the report the
    /// subject came from.
    ///
    /// `current` is `None` when the analyzer attests no content identity at
    /// all. That is refused for the same reason a mismatch is: the request
    /// asked for a guarantee nothing here can establish.
    StaleWorkspaceGeneration {
        requested: ExplanationGeneration,
        current: Option<ExplanationGeneration>,
    },
    /// This policy family has no explanation adapter for this question yet.
    ///
    /// `supported` names the families that *do* have one, so a caller learns
    /// the whole answer from one error rather than by probing.
    ExplanationAdapterUnavailable {
        analysis_type: PolicyAnalysisType,
        question: ExplanationQuestion,
        supported: Vec<PolicyAnalysisType>,
    },
    /// The loaded match policy carries no `/analysis/selector`.
    SelectorUnavailable,
    /// The loaded assertion policy carries no relational row plan, so it has
    /// no row bindings a candidate could be tested against.
    RelationalPlanUnavailable,
    /// The relational plan names a binding whose resolved selector is missing.
    BindingSelectorUnavailable {
        binding: String,
    },
    /// The policy's own seed declares no bounded search scope, so a near-miss
    /// ranking has nothing to enumerate from short of the whole repository,
    /// which it never does. The message is diagnostic text, never parsed.
    NearMissScopeUnavailable {
        reason: String,
    },
    /// The nominated candidate path is not a workspace-relative path.
    CandidateOutsideWorkspace {
        path: String,
        reason: WorkspaceRelativePathError,
    },
    /// The nominated candidate range ends before it starts.
    ReversedCandidateRange {
        start: u64,
        end: u64,
    },
    /// A `flow` or `taint` candidate is a pair: the origin (source) position
    /// and the observation (sink) position. One position does not say which
    /// value the question is about, so it is refused rather than guessed.
    CandidateSourceRequired {
        analysis_type: PolicyAnalysisType,
    },
    /// A source position was nominated for a family whose candidate is one
    /// position, so the extra position would be silently ignored.
    CandidateSourceUnsupported {
        analysis_type: PolicyAnalysisType,
    },
    /// The limits cannot hold even the mandatory root of an explanation.
    BudgetExhausted {
        limit: ExplanationBudgetLimit,
    },
    /// A semantic explanation reached its request deadline while the
    /// workspace was still preparing persisted semantic IR. Preparation keeps
    /// running and commits durably; the caller may retry.
    SemanticIrStillPreparing {
        completed: usize,
        total: usize,
    },
    /// This view cannot write semantic IR (a read-only or hosted resident
    /// view), and its evaluated files lack it, so the explanation fails closed
    /// rather than reading missing rows.
    SemanticIrNotPrepared {
        missing_count: usize,
    },
    ResolutionStillPreparing {
        completed: usize,
        total: usize,
    },
    ResolutionNotPrepared {
        cause: brokk_bifrost_analysis::analyzer::ResolutionNotPreparedCause,
        missing_count: usize,
    },
    ResolutionCancelled,
    /// A typed analyzer store failure prevented the explanation.
    Store(brokk_bifrost_core::analyzer::store_error::StoreError),
    /// The host could not load, select, or evaluate the policy an explanation
    /// was requested for. The message is diagnostic text, never parsed.
    PolicyUnavailable {
        message: String,
    },
    /// The selection named more than one policy. An explanation is about one
    /// policy, so the caller must narrow it.
    AmbiguousPolicySelection {
        selected: usize,
    },
}

impl ExplainError {
    /// The adapter-unavailable condition for one question, carrying the list
    /// of families that question *does* support.
    pub fn adapter_unavailable(
        analysis_type: PolicyAnalysisType,
        question: ExplanationQuestion,
    ) -> Self {
        let supported = match question {
            ExplanationQuestion::Why => WHY_ADAPTER_ANALYSIS_TYPES,
            ExplanationQuestion::WhyNot => WHY_NOT_ADAPTER_ANALYSIS_TYPES,
            ExplanationQuestion::NearMiss => NEAR_MISS_ADAPTER_ANALYSIS_TYPES,
        };
        Self::ExplanationAdapterUnavailable {
            analysis_type,
            question,
            supported: supported.to_vec(),
        }
    }
}

impl fmt::Display for ExplainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModelFree => formatter
                .write_str("this operation is model-free; no semantic-model activation applies"),
            Self::FindingNotFound { finding } => {
                write!(
                    formatter,
                    "the run retains no finding with identity {finding}"
                )
            }
            Self::StaleWorkspaceGeneration { requested, current } => match current {
                Some(current) => write!(
                    formatter,
                    "the request pinned workspace generation {requested}, \
                     but the analyzer is serving {current}"
                ),
                None => write!(
                    formatter,
                    "the request pinned workspace generation {requested}, \
                     but the analyzer attests no workspace generation"
                ),
            },
            Self::ExplanationAdapterUnavailable {
                analysis_type,
                question,
                supported,
            } => {
                let supported = supported
                    .iter()
                    .map(|analysis_type| analysis_type.label())
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(
                    formatter,
                    "a {} explanation adapter for {} policies is not yet implemented; \
                     supported analysis types: {supported}",
                    question.label(),
                    analysis_type.label()
                )
            }
            Self::SelectorUnavailable => {
                formatter.write_str("the loaded match policy carries no resolved selector")
            }
            Self::RelationalPlanUnavailable => {
                formatter.write_str("the loaded assertion policy carries no relational row plan")
            }
            Self::BindingSelectorUnavailable { binding } => write!(
                formatter,
                "the relational plan's binding `{binding}` carries no resolved selector"
            ),
            Self::NearMissScopeUnavailable { reason } => write!(
                formatter,
                "the policy declares no bounded near-miss search scope: {reason}"
            ),
            Self::CandidateOutsideWorkspace { path, reason } => write!(
                formatter,
                "candidate path {path:?} is not inside the workspace: {reason}"
            ),
            Self::ReversedCandidateRange { start, end } => write!(
                formatter,
                "candidate byte range start {start} exceeds end {end}"
            ),
            Self::CandidateSourceRequired { analysis_type } => write!(
                formatter,
                "a why_not candidate for a {} policy names a source position as well as the \
                 observation position; supply candidate_source (MCP) or \
                 --explain-candidate-source (CLI)",
                analysis_type.label()
            ),
            Self::CandidateSourceUnsupported { analysis_type } => write!(
                formatter,
                "a why_not candidate for a {} policy is one position; a source position \
                 applies only to flow and taint policies",
                analysis_type.label()
            ),
            Self::BudgetExhausted { limit } => write!(
                formatter,
                "the explanation limit {} cannot hold a minimal explanation",
                limit.label()
            ),
            Self::SemanticIrStillPreparing { .. } => {
                formatter.write_str("semantic IR is still being prepared")
            }
            Self::SemanticIrNotPrepared { .. } => {
                formatter.write_str("semantic IR is not prepared for this snapshot")
            }
            Self::ResolutionStillPreparing { .. } => {
                formatter.write_str("resolution is still being prepared")
            }
            Self::ResolutionNotPrepared { cause, .. } => {
                formatter.write_str(&cause.snapshot_message())
            }
            Self::ResolutionCancelled => {
                formatter.write_str("resolution preparation was cancelled")
            }
            Self::Store(error) => write!(formatter, "analyzer store failure: {error}"),
            Self::PolicyUnavailable { message } => write!(
                formatter,
                "the policy an explanation was requested for is unavailable: {message}"
            ),
            Self::AmbiguousPolicySelection { selected } => write!(
                formatter,
                "an explanation is about one policy, but the selection named {selected}"
            ),
        }
    }
}

impl std::error::Error for ExplainError {}

/// One explicit position a caller believes should have matched.
///
/// A candidate is a workspace-relative path plus a byte range. A single offset
/// is spelled as an empty range at that offset ([`ExplanationCandidate::at_offset`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplanationCandidate {
    path: WorkspaceRelativePath,
    byte_start: u64,
    byte_end: u64,
}

impl ExplanationCandidate {
    /// A candidate at one byte offset.
    ///
    /// # Errors
    ///
    /// [`ExplainError::CandidateOutsideWorkspace`] when `path` is absolute,
    /// escapes the workspace with `..`, or is otherwise not a portable
    /// workspace-relative path.
    pub fn at_offset(path: &str, byte_offset: u64) -> Result<Self, ExplainError> {
        Self::in_range(path, byte_offset, byte_offset)
    }

    /// A candidate covering the half-open byte range `[byte_start, byte_end)`.
    ///
    /// # Errors
    ///
    /// [`ExplainError::CandidateOutsideWorkspace`] for a path that is not
    /// workspace-relative, and [`ExplainError::ReversedCandidateRange`] when
    /// the range ends before it starts.
    pub fn in_range(path: &str, byte_start: u64, byte_end: u64) -> Result<Self, ExplainError> {
        if byte_start > byte_end {
            return Err(ExplainError::ReversedCandidateRange {
                start: byte_start,
                end: byte_end,
            });
        }
        let parsed =
            WorkspaceRelativePath::new(path).map_err(|reason: WorkspaceRelativePathError| {
                ExplainError::CandidateOutsideWorkspace {
                    path: path.to_string(),
                    reason,
                }
            })?;
        Ok(Self {
            path: parsed,
            byte_start,
            byte_end,
        })
    }

    pub const fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }
    pub const fn byte_start(&self) -> u64 {
        self.byte_start
    }
    pub const fn byte_end(&self) -> u64 {
        self.byte_end
    }
    /// True when this candidate names one position rather than a region.
    pub const fn is_point(&self) -> bool {
        self.byte_start == self.byte_end
    }
}

/// One explicit flow or taint candidate: where the tracked value should enter
/// and where it should be observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowExplanationCandidate {
    source: ExplanationCandidate,
    observation: ExplanationCandidate,
}

impl FlowExplanationCandidate {
    /// `source` is the origin (flow) or source (taint) position, and
    /// `observation` the observation (flow) or sink (taint) position.
    pub const fn new(source: ExplanationCandidate, observation: ExplanationCandidate) -> Self {
        Self {
            source,
            observation,
        }
    }
    pub const fn source(&self) -> &ExplanationCandidate {
        &self.source
    }
    pub const fn observation(&self) -> &ExplanationCandidate {
        &self.observation
    }
}

/// Which question a host is asking about one policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExplanationTarget {
    /// Why does this retained finding exist? The policy is evaluated once and
    /// the finding is looked up in the resulting run.
    Finding(PolicyFindingId),
    /// Why is this candidate not reported? The policy is loaded but not
    /// evaluated; only the bounded candidate-specific plan runs.
    Candidate(ExplanationCandidate),
    /// Why is this flow or taint candidate -- a source position and an
    /// observation position -- not reported? Only the analysis regions that
    /// bind both sites are compiled into a solve (issue 3686).
    FlowCandidate(FlowExplanationCandidate),
}

/// Where a ranking's candidate subjects come from.
///
/// There is deliberately no third option. Enumeration is either the caller's
/// own list or the policy's own bounded seed scope; nothing here ever walks a
/// workspace that the policy did not already prune.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NearMissCandidates {
    /// The caller nominated every subject. Nothing is searched for, and a
    /// nominated subject outside the policy's own scope reports `scope` as its
    /// failing conjunct rather than being silently dropped.
    Supplied(Vec<ExplanationCandidate>),
    /// A separately budgeted search whose scope is the policy's own seed: its
    /// kind union, language filter and path globs, with every other declared
    /// predicate relaxed.
    PolicySeedSearch,
}

const NODE_ID_BYTES: usize = 16;

/// What one explanation node stands for.
///
/// The five kinds slice 1 fixed are joined by one relational kind in slice 2.
/// A kind is presentation-independent: a consumer groups and filters on it
/// without parsing prose.
///
/// # Additive vocabulary
///
/// `relation_binding` was added after `bifrost_policy_explanation/v1` shipped
/// and `derivation` was added with the flow/taint adapter (issue 2497). Each
/// addition is strictly additive -- no existing node changed kind, shape, or
/// identity, and no previously emitted document contains the new tag -- so the
/// format string stayed `v1` for both (see the ExecPlan Decision Log for issue
/// 2439 slices 2-3). `effect_derivation` (issue 3207) is additive in the same
/// way but carries the format to `v2`, because an effect chain is the answer a
/// consumer of the effect reference policy reads rather than one more interior
/// node it can fall through on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplanationNodeKind {
    /// One analyzer row: a seed row, a step result, the `via` row a step
    /// travelled through, one representative row behind an assertion, or one
    /// origin a tracked value entered at.
    SourceFact,
    /// One selector or relational-plan stage: a source or typed operator.
    SelectorStage,
    /// One authored relational row binding: a named relation and what its
    /// executed query said. Its children are that binding's selector stages.
    RelationBinding,
    /// One retained derivation the solver proved: a whole witness path, or one
    /// step of that path in path order. A derivation is not a selector stage --
    /// nothing about it was re-executed, and its order is the path's, not the
    /// plan's.
    Derivation,
    /// One link of a declared-effect chain: the effect a contributing row
    /// carries, the reviewed declaration it was declared by, the propagation
    /// the analyzer walked to reach it, or the timing that classification was
    /// composed under. An effect chain is not a solver witness -- nothing was
    /// proved about a value -- and it is not a source fact, because its whole
    /// content is the derivation between two procedures.
    EffectDerivation,
    /// One authored assertion and the verdict its aggregate produced.
    Assertion,
    /// What the run's coverage does or does not license.
    CoverageObligation,
    /// The root of the projection: the finding that exists, or the candidate
    /// that does not.
    FindingProjection,
}

impl ExplanationNodeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SourceFact => "source_fact",
            Self::SelectorStage => "selector_stage",
            Self::RelationBinding => "relation_binding",
            Self::Derivation => "derivation",
            Self::EffectDerivation => "effect_derivation",
            Self::Assertion => "assertion",
            Self::CoverageObligation => "coverage_obligation",
            Self::FindingProjection => "finding_projection",
        }
    }
}

/// What one node concluded.
///
/// `Unknown` is deliberately not a flavour of `Failed`: it states that the
/// analyzer could not decide, so a consumer must not read it as evidence of
/// absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExplanationOutcome {
    /// The stage held, or the fact is present.
    Satisfied,
    /// The stage did not hold, and the analyzer's answer was trustworthy
    /// enough to say so.
    Failed,
    /// The analyzer could not decide. Never evidence of absence.
    Unknown,
}

impl ExplanationOutcome {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Satisfied => "satisfied",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// A stable, content-derived node identifier.
///
/// The identifier is the first 16 bytes of a domain-separated SHA-256 over, in
/// order: the node's structural path from the root (its sibling index at each
/// level), its kind, outcome, label, expected and actual strings, exact
/// location, incomplete reasons, own truncation record, and the identifiers of
/// its retained children. Equal identifiers therefore mean equal subtrees at
/// equal positions, and no identifier depends on anything process-local.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExplanationNodeId([u8; NODE_ID_BYTES]);

impl ExplanationNodeId {
    #[doc(hidden)]
    pub const fn from_bytes(bytes: [u8; NODE_ID_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; NODE_ID_BYTES] {
        &self.0
    }
}

impl fmt::Display for ExplanationNodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}

impl Serialize for ExplanationNodeId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

/// One node of a bounded explanation tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExplanationNode {
    id: ExplanationNodeId,
    kind: ExplanationNodeKind,
    outcome: ExplanationOutcome,
    /// A short, stable, snake_case identifier for this node's role: a query
    /// step operation, a row domain, or a fixed structural label.
    label: String,
    /// What the policy asked for at this node, when stating it adds anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<String>,
    /// What the analyzer actually reported at this node.
    #[serde(skip_serializing_if = "Option::is_none")]
    actual: Option<String>,
    /// The exact source location this node is about, where one exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<PolicySourceLocation>,
    /// Why an `Unknown` outcome could not be decided, mapped from the query's
    /// own completion through the evaluator's existing mapping.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reasons: Vec<PolicyIncompleteReason>,
    children: Vec<ExplanationNode>,
    children_truncated: bool,
    omitted_children_lower_bound: u64,
}

impl ExplanationNode {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        id: ExplanationNodeId,
        kind: ExplanationNodeKind,
        outcome: ExplanationOutcome,
        label: String,
        expected: Option<String>,
        actual: Option<String>,
        location: Option<PolicySourceLocation>,
        reasons: Vec<PolicyIncompleteReason>,
        children: Vec<ExplanationNode>,
        children_truncated: bool,
        omitted_children_lower_bound: u64,
    ) -> Self {
        Self {
            id,
            kind,
            outcome,
            label,
            expected,
            actual,
            location,
            reasons,
            children,
            children_truncated,
            omitted_children_lower_bound,
        }
    }

    pub const fn id(&self) -> ExplanationNodeId {
        self.id
    }
    pub const fn kind(&self) -> ExplanationNodeKind {
        self.kind
    }
    pub const fn outcome(&self) -> ExplanationOutcome {
        self.outcome
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    pub fn expected(&self) -> Option<&str> {
        self.expected.as_deref()
    }
    pub fn actual(&self) -> Option<&str> {
        self.actual.as_deref()
    }
    pub const fn location(&self) -> Option<&PolicySourceLocation> {
        self.location.as_ref()
    }
    pub fn reasons(&self) -> &[PolicyIncompleteReason] {
        &self.reasons
    }
    pub fn children(&self) -> &[ExplanationNode] {
        &self.children
    }
    pub const fn children_truncated(&self) -> bool {
        self.children_truncated
    }
    pub const fn omitted_children_lower_bound(&self) -> u64 {
        self.omitted_children_lower_bound
    }

    /// Every node of this subtree in deterministic pre-order.
    pub fn walk(&self) -> Vec<&Self> {
        let mut nodes = Vec::new();
        self.push_walk(&mut nodes);
        nodes
    }

    fn push_walk<'a>(&'a self, nodes: &mut Vec<&'a Self>) {
        nodes.push(self);
        for child in &self.children {
            child.push_walk(nodes);
        }
    }
}

/// What an explanation is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExplanationSubject {
    /// A retained finding, addressed by its stable identity.
    Finding {
        finding_id: PolicyFindingId,
        location: PolicySourceLocation,
    },
    /// One explicit candidate position the caller nominated.
    Candidate {
        path: String,
        byte_start: u64,
        byte_end: u64,
    },
    /// One explicit flow or taint candidate: the origin (source) position the
    /// tracked value should enter at, and the observation (sink) position it
    /// should reach (issue 3686). Added after `bifrost_policy_explanation/v2`
    /// shipped; it is additive, because no earlier question produces it.
    FlowCandidate {
        source: ExplanationPosition,
        observation: ExplanationPosition,
    },
}

/// One nominated position inside a [`ExplanationSubject::FlowCandidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExplanationPosition {
    path: String,
    byte_start: u64,
    byte_end: u64,
}

impl ExplanationPosition {
    #[doc(hidden)]
    pub fn from_candidate(candidate: &ExplanationCandidate) -> Self {
        Self {
            path: candidate.path().as_str().to_owned(),
            byte_start: candidate.byte_start(),
            byte_end: candidate.byte_end(),
        }
    }
    #[doc(hidden)]
    pub fn path_capacity(&self) -> usize {
        self.path.capacity()
    }

    pub fn path(&self) -> &str {
        &self.path
    }
    pub const fn byte_start(&self) -> u64 {
        self.byte_start
    }
    pub const fn byte_end(&self) -> u64 {
        self.byte_end
    }
}

/// What the explicit limits removed from this explanation.
///
/// Each pair follows the crate's `*_truncated` plus `omitted_*_lower_bound`
/// convention: the flag is true exactly when the lower bound is non-zero, and
/// the bound is a lower bound because a dropped subtree is only counted as far
/// as it was built.
///
/// `omitted_nodes_lower_bound` counts every node dropped for any reason. The
/// depth, byte, and text pairs then name the specific limit that did the
/// dropping, so a caller can raise the right one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct ExplanationTruncation {
    nodes_truncated: bool,
    omitted_nodes_lower_bound: u64,
    depth_truncated: bool,
    omitted_depth_levels_lower_bound: u64,
    bytes_truncated: bool,
    omitted_bytes_lower_bound: u64,
    text_truncated: bool,
    omitted_text_bytes_lower_bound: u64,
}

impl ExplanationTruncation {
    pub const fn nodes_truncated(&self) -> bool {
        self.nodes_truncated
    }
    pub const fn omitted_nodes_lower_bound(&self) -> u64 {
        self.omitted_nodes_lower_bound
    }
    pub const fn depth_truncated(&self) -> bool {
        self.depth_truncated
    }
    pub const fn omitted_depth_levels_lower_bound(&self) -> u64 {
        self.omitted_depth_levels_lower_bound
    }
    pub const fn bytes_truncated(&self) -> bool {
        self.bytes_truncated
    }
    pub const fn omitted_bytes_lower_bound(&self) -> u64 {
        self.omitted_bytes_lower_bound
    }
    pub const fn text_truncated(&self) -> bool {
        self.text_truncated
    }
    pub const fn omitted_text_bytes_lower_bound(&self) -> u64 {
        self.omitted_text_bytes_lower_bound
    }

    /// True when any limit removed anything.
    pub const fn is_truncated(&self) -> bool {
        self.nodes_truncated || self.depth_truncated || self.bytes_truncated || self.text_truncated
    }

    #[doc(hidden)]
    pub fn omit_nodes(&mut self, count: u64) {
        add_omitted_amount(
            &mut self.nodes_truncated,
            &mut self.omitted_nodes_lower_bound,
            count,
        );
    }

    #[doc(hidden)]
    pub fn omit_depth_levels(&mut self, levels: u64) {
        if levels == 0 {
            return;
        }
        self.depth_truncated = true;
        self.omitted_depth_levels_lower_bound = self.omitted_depth_levels_lower_bound.max(levels);
    }

    #[doc(hidden)]
    pub fn omit_bytes(&mut self, bytes: u64) {
        add_omitted_amount(
            &mut self.bytes_truncated,
            &mut self.omitted_bytes_lower_bound,
            bytes,
        );
    }

    #[doc(hidden)]
    pub fn omit_text_bytes(&mut self, bytes: u64) {
        add_omitted_amount(
            &mut self.text_truncated,
            &mut self.omitted_text_bytes_lower_bound,
            bytes,
        );
    }
}

/// A complete explanation document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyExplanation {
    format: &'static str,
    question: ExplanationQuestion,
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    subject: ExplanationSubject,
    outcome: ExplanationOutcome,
    node_count: u64,
    root: ExplanationNode,
    truncation: ExplanationTruncation,
    /// Whether the semantic models the workspace selected were active when
    /// this answer was computed. Anything but `ready` or `no_models` makes
    /// every model-dependent conclusion `unknown` (#13182).
    semantic_models: SemanticModelOverlayStatus,
    /// The workspace generation this answer was produced under, when the
    /// surface that produced it knew one. A caller reads it once and pins it
    /// on every later question about the same report.
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_generation: Option<ExplanationGeneration>,
}

impl PolicyExplanation {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        question: ExplanationQuestion,
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        analysis_type: PolicyAnalysisType,
        subject: ExplanationSubject,
        outcome: ExplanationOutcome,
        node_count: u64,
        root: ExplanationNode,
        truncation: ExplanationTruncation,
        semantic_models: SemanticModelOverlayStatus,
    ) -> Self {
        Self {
            format: POLICY_EXPLANATION_FORMAT,
            question,
            policy_id,
            policy_hash,
            analysis_type,
            subject,
            outcome,
            node_count,
            root,
            truncation,
            semantic_models,
            workspace_generation: None,
        }
    }

    pub const fn format(&self) -> &'static str {
        self.format
    }
    pub const fn question(&self) -> ExplanationQuestion {
        self.question
    }
    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }
    pub const fn policy_hash(&self) -> PolicySemanticHash {
        self.policy_hash
    }
    pub const fn analysis_type(&self) -> PolicyAnalysisType {
        self.analysis_type
    }
    pub const fn subject(&self) -> &ExplanationSubject {
        &self.subject
    }
    /// The root node's outcome, lifted so a caller can decide without walking.
    pub const fn outcome(&self) -> ExplanationOutcome {
        self.outcome
    }
    pub const fn node_count(&self) -> u64 {
        self.node_count
    }
    pub const fn root(&self) -> &ExplanationNode {
        &self.root
    }
    pub const fn truncation(&self) -> &ExplanationTruncation {
        &self.truncation
    }
    pub const fn semantic_models(&self) -> &SemanticModelOverlayStatus {
        &self.semantic_models
    }
    pub const fn workspace_generation(&self) -> Option<ExplanationGeneration> {
        self.workspace_generation
    }

    /// State the workspace generation this answer was produced under.
    ///
    /// Set at the host boundary rather than threaded through every adapter:
    /// the adapters read a retained run or a bounded prefix and none of them
    /// owns an analyzer, while the boundary that opened the workspace does.
    #[must_use]
    pub const fn answered_under(mut self, generation: Option<ExplanationGeneration>) -> Self {
        self.workspace_generation = generation;
        self
    }

    /// Every retained node in deterministic pre-order, root first.
    pub fn nodes(&self) -> Vec<&ExplanationNode> {
        self.root.walk()
    }

    /// Serialize to canonical JSON. Field order is declaration order, so two
    /// equal explanations render byte-identically.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("the explanation model is serializable")
    }
}

/// Explicit bounds on one explanation.
///
/// Every bound is enforced by construction, and every enforcement is reported
/// through [`ExplanationTruncation`]. A caller that raises a bound gets more
/// nodes; a caller that lowers one gets a smaller but still well-formed and
/// still honestly-labelled document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplanationLimits {
    max_nodes: usize,
    max_depth: usize,
    max_children_per_node: usize,
    max_retained_bytes: usize,
    max_text_bytes: usize,
    max_prefix_executions: usize,
    max_relation_executions: usize,
    max_near_miss_candidates: usize,
    max_near_miss_executions: usize,
    /// The semantic-model activation the answer is computed under. Set by the
    /// host entry points from one captured activation read. `None` only for a
    /// caller that invokes an adapter directly: an adapter that has an
    /// analyzer then states that analyzer's publication
    /// (by capturing its publication). `explain_finding` reads only a
    /// run, which does not record its activation, so it takes the status as
    /// an argument.
    semantic_models: Option<Arc<SemanticModelOverlayStatus>>,
}

impl Default for ExplanationLimits {
    fn default() -> Self {
        Self {
            max_nodes: 256,
            max_depth: 8,
            max_children_per_node: 64,
            max_retained_bytes: 64 * 1024,
            max_text_bytes: 512,
            // Source-prefix walks and key-scoped relational queries share
            // one total. Each query also obeys the policy's execution bounds.
            max_prefix_executions: 64,
            max_relation_executions: 64,
            // A ranking is read by a human refining a rule, so the default
            // retains a page of subjects rather than a corpus.
            max_near_miss_candidates: 16,
            // One execution per declared conjunct plus the scope rung. A seed
            // pattern declares far fewer than 16 predicates in practice, and a
            // relational plan's extra row bindings draw on the same total.
            max_near_miss_executions: 16,
            semantic_models: None,
        }
    }
}

static NO_MODELS: SemanticModelOverlayStatus = SemanticModelOverlayStatus::NoModels;

impl ExplanationLimits {
    #[doc(hidden)]
    pub fn has_semantic_models(&self) -> bool {
        self.semantic_models.is_some()
    }

    /// The semantic-model status the answer is computed under.
    pub fn semantic_models(&self) -> &SemanticModelOverlayStatus {
        self.semantic_models.as_deref().unwrap_or(&NO_MODELS)
    }

    /// State the activation a host captured for this question.
    #[must_use]
    pub fn under_semantic_models(&self, status: &SemanticModelOverlayStatus) -> Self {
        Self {
            semantic_models: Some(Arc::new(status.clone())),
            ..self.clone()
        }
    }

    /// The root counts as depth 1, so `max_depth` is a level count.
    pub const fn max_depth(&self) -> usize {
        self.max_depth
    }
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }
    pub const fn max_children_per_node(&self) -> usize {
        self.max_children_per_node
    }
    pub const fn max_retained_bytes(&self) -> usize {
        self.max_retained_bytes
    }
    pub const fn max_text_bytes(&self) -> usize {
        self.max_text_bytes
    }
    /// How many source-prefix and relational key queries `why-not` may execute.
    pub const fn max_prefix_executions(&self) -> usize {
        self.max_prefix_executions
    }
    /// Bounded key-scoped source queries shared by joins and group replay.
    pub const fn max_relation_executions(&self) -> usize {
        self.max_relation_executions
    }
    #[must_use]
    pub const fn with_max_relation_executions(mut self, value: usize) -> Self {
        self.max_relation_executions = value;
        self
    }
    /// How many ranked subjects a near-miss ranking retains.
    pub const fn max_near_miss_candidates(&self) -> usize {
        self.max_near_miss_candidates
    }
    /// How many bounded queries a near-miss ranking may execute, including the
    /// one that enumerates the candidate set.
    pub const fn max_near_miss_executions(&self) -> usize {
        self.max_near_miss_executions
    }

    #[must_use]
    pub const fn with_max_nodes(mut self, value: usize) -> Self {
        self.max_nodes = value;
        self
    }
    #[must_use]
    pub const fn with_max_depth(mut self, value: usize) -> Self {
        self.max_depth = value;
        self
    }
    #[must_use]
    pub const fn with_max_children_per_node(mut self, value: usize) -> Self {
        self.max_children_per_node = value;
        self
    }
    #[must_use]
    pub const fn with_max_retained_bytes(mut self, value: usize) -> Self {
        self.max_retained_bytes = value;
        self
    }
    #[must_use]
    pub const fn with_max_text_bytes(mut self, value: usize) -> Self {
        self.max_text_bytes = value;
        self
    }
    #[must_use]
    pub const fn with_max_prefix_executions(mut self, value: usize) -> Self {
        self.max_prefix_executions = value;
        self
    }
    #[must_use]
    pub const fn with_max_near_miss_candidates(mut self, value: usize) -> Self {
        self.max_near_miss_candidates = value;
        self
    }
    #[must_use]
    pub const fn with_max_near_miss_executions(mut self, value: usize) -> Self {
        self.max_near_miss_executions = value;
        self
    }
}

/// How one ranking obtained its candidates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NearMissEnumeration {
    /// The caller supplied the list.
    Supplied { supplied: u64 },
    /// The policy's own seed scope was searched.
    PolicySeed {
        /// The scope that bounded the search, rendered for a reader.
        scope: String,
        /// Distinct subjects the scope rung returned.
        rows: u64,
        /// True when the scope query completed and declared itself exhaustive,
        /// so the candidate set is the whole of what the scope contains.
        exhaustive: bool,
    },
}

/// One ranked subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NearMissEntry {
    /// Position in the ranking, 1-based and dense.
    rank: u64,
    subject: ExplanationSubject,
    /// `satisfied` means every declared conjunct held, `failed` means an
    /// exhaustive rung dropped the subject, and `unknown` means no rung could
    /// decide it. `unknown` is never evidence of distance.
    outcome: ExplanationOutcome,
    declared_conjuncts: u64,
    satisfied_conjuncts: u64,
    /// The distance. Smaller is nearer.
    unsatisfied_conjuncts: u64,
    /// The first declared conjunct the subject did not satisfy, absent when it
    /// satisfied them all or when no rung could decide.
    #[serde(skip_serializing_if = "Option::is_none")]
    failing_conjunct: Option<String>,
    /// Why an `unknown` outcome could not be decided.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reasons: Vec<PolicyIncompleteReason>,
    /// What the ladder observed, in prose.
    actual: String,
}

impl NearMissEntry {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        rank: u64,
        subject: ExplanationSubject,
        outcome: ExplanationOutcome,
        declared_conjuncts: u64,
        satisfied_conjuncts: u64,
        failing_conjunct: Option<String>,
        reasons: Vec<PolicyIncompleteReason>,
        actual: String,
    ) -> Self {
        Self {
            rank,
            subject,
            outcome,
            declared_conjuncts,
            satisfied_conjuncts,
            unsatisfied_conjuncts: declared_conjuncts.saturating_sub(satisfied_conjuncts),
            failing_conjunct,
            reasons,
            actual,
        }
    }
    #[doc(hidden)]
    pub fn failing_conjunct_capacity(&self) -> usize {
        self.failing_conjunct.as_ref().map_or(0, String::capacity)
    }
    #[doc(hidden)]
    pub fn actual_capacity(&self) -> usize {
        self.actual.capacity()
    }

    pub const fn rank(&self) -> u64 {
        self.rank
    }
    pub const fn subject(&self) -> &ExplanationSubject {
        &self.subject
    }
    pub const fn outcome(&self) -> ExplanationOutcome {
        self.outcome
    }
    pub const fn declared_conjuncts(&self) -> u64 {
        self.declared_conjuncts
    }
    pub const fn satisfied_conjuncts(&self) -> u64 {
        self.satisfied_conjuncts
    }
    pub const fn unsatisfied_conjuncts(&self) -> u64 {
        self.unsatisfied_conjuncts
    }
    pub fn failing_conjunct(&self) -> Option<&str> {
        self.failing_conjunct.as_deref()
    }
    pub fn reasons(&self) -> &[PolicyIncompleteReason] {
        &self.reasons
    }
    pub fn actual(&self) -> &str {
        &self.actual
    }
}

/// What the explicit bounds removed from one ranking.
///
/// The crate's `*_truncated` plus `omitted_*_lower_bound` convention: the flag
/// is true exactly when the bound is non-zero, and the bound is a lower bound
/// because an execution that never ran cannot report what it would have found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct NearMissTruncation {
    candidates_truncated: bool,
    omitted_candidates_lower_bound: u64,
    executions_truncated: bool,
    omitted_executions_lower_bound: u64,
    bytes_truncated: bool,
    omitted_bytes_lower_bound: u64,
    text_truncated: bool,
    omitted_text_bytes_lower_bound: u64,
}

impl NearMissTruncation {
    pub const fn candidates_truncated(&self) -> bool {
        self.candidates_truncated
    }
    pub const fn omitted_candidates_lower_bound(&self) -> u64 {
        self.omitted_candidates_lower_bound
    }
    pub const fn executions_truncated(&self) -> bool {
        self.executions_truncated
    }
    pub const fn omitted_executions_lower_bound(&self) -> u64 {
        self.omitted_executions_lower_bound
    }
    pub const fn bytes_truncated(&self) -> bool {
        self.bytes_truncated
    }
    pub const fn omitted_bytes_lower_bound(&self) -> u64 {
        self.omitted_bytes_lower_bound
    }
    pub const fn text_truncated(&self) -> bool {
        self.text_truncated
    }
    pub const fn omitted_text_bytes_lower_bound(&self) -> u64 {
        self.omitted_text_bytes_lower_bound
    }
    /// True when any bound removed anything.
    pub const fn is_truncated(&self) -> bool {
        self.candidates_truncated
            || self.executions_truncated
            || self.bytes_truncated
            || self.text_truncated
    }

    #[doc(hidden)]
    pub fn omit_candidates(&mut self, count: u64) {
        add_omitted_amount(
            &mut self.candidates_truncated,
            &mut self.omitted_candidates_lower_bound,
            count,
        );
    }

    #[doc(hidden)]
    pub fn omit_executions(&mut self, count: u64) {
        add_omitted_amount(
            &mut self.executions_truncated,
            &mut self.omitted_executions_lower_bound,
            count,
        );
    }

    #[doc(hidden)]
    pub fn omit_bytes(&mut self, bytes: u64) {
        add_omitted_amount(
            &mut self.bytes_truncated,
            &mut self.omitted_bytes_lower_bound,
            bytes,
        );
    }

    #[doc(hidden)]
    pub fn omit_text_bytes(&mut self, bytes: u64) {
        add_omitted_amount(
            &mut self.text_truncated,
            &mut self.omitted_text_bytes_lower_bound,
            bytes,
        );
    }
}

/// A complete near-miss ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyNearMissRanking {
    format: &'static str,
    question: ExplanationQuestion,
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    enumeration: NearMissEnumeration,
    /// The declared conjuncts in ladder order, `scope` first. An entry's
    /// `failing_conjunct` is always one of these labels.
    conjuncts: Vec<String>,
    /// Distinct subjects the ladder measured, before the retention bound.
    candidates_considered: u64,
    /// Bounded queries this ranking actually ran, the scope rung included.
    executions_used: u64,
    entries: Vec<NearMissEntry>,
    truncation: NearMissTruncation,
    /// Whether the semantic models the workspace selected were active when
    /// this ranking was computed; anything but `ready` or `no_models` makes
    /// every entry `unknown` (#13182). Present even when `entries` is empty.
    semantic_models: SemanticModelOverlayStatus,
    /// The workspace generation this ranking was produced under, when the
    /// surface that produced it knew one. Stated for the same reason an
    /// explanation states it: a caller pins it on the next question.
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_generation: Option<ExplanationGeneration>,
}

impl PolicyNearMissRanking {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        analysis_type: PolicyAnalysisType,
        enumeration: NearMissEnumeration,
        conjuncts: Vec<String>,
        candidates_considered: u64,
        executions_used: u64,
        entries: Vec<NearMissEntry>,
        truncation: NearMissTruncation,
        semantic_models: SemanticModelOverlayStatus,
    ) -> Self {
        Self {
            format: POLICY_NEAR_MISS_FORMAT,
            question: ExplanationQuestion::NearMiss,
            policy_id,
            policy_hash,
            analysis_type,
            enumeration,
            conjuncts,
            candidates_considered,
            executions_used,
            entries,
            truncation,
            semantic_models,
            workspace_generation: None,
        }
    }

    pub const fn format(&self) -> &'static str {
        self.format
    }
    pub const fn question(&self) -> ExplanationQuestion {
        self.question
    }
    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }
    pub const fn policy_hash(&self) -> PolicySemanticHash {
        self.policy_hash
    }
    pub const fn analysis_type(&self) -> PolicyAnalysisType {
        self.analysis_type
    }
    pub const fn semantic_models(&self) -> &SemanticModelOverlayStatus {
        &self.semantic_models
    }
    pub const fn enumeration(&self) -> &NearMissEnumeration {
        &self.enumeration
    }
    pub fn conjuncts(&self) -> &[String] {
        &self.conjuncts
    }
    pub const fn candidates_considered(&self) -> u64 {
        self.candidates_considered
    }
    pub const fn executions_used(&self) -> u64 {
        self.executions_used
    }
    pub fn entries(&self) -> &[NearMissEntry] {
        &self.entries
    }
    pub const fn truncation(&self) -> &NearMissTruncation {
        &self.truncation
    }
    pub const fn workspace_generation(&self) -> Option<ExplanationGeneration> {
        self.workspace_generation
    }

    /// State the workspace generation this ranking was produced under. Set at
    /// the host boundary, exactly as [`PolicyExplanation::answered_under`] is.
    #[must_use]
    pub const fn answered_under(mut self, generation: Option<ExplanationGeneration>) -> Self {
        self.workspace_generation = generation;
        self
    }

    /// Serialize to canonical JSON. Field order is declaration order, so two
    /// equal rankings render byte-identically.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("the near-miss model is serializable")
    }
}

fn add_omitted_amount(truncated: &mut bool, lower_bound: &mut u64, amount: u64) {
    if amount == 0 {
        return;
    }
    *truncated = true;
    *lower_bound = lower_bound.saturating_add(amount);
}

impl crate::RetainedSize for ExplanationSubject {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(match self {
            Self::Finding { location, .. } => crate::retained_extra(location),
            Self::Candidate { path, .. } => path.capacity(),
            Self::FlowCandidate {
                source,
                observation,
            } => source
                .path_capacity()
                .saturating_add(observation.path_capacity()),
        })
    }
}
