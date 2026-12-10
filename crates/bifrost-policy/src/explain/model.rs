//! The versioned, bounded explanation schema.
//!
//! Everything a `why` or `why-not` answer publishes lives here: the node tree,
//! its stable content-derived identifiers, the explicit limits that bound it,
//! and the truncation record that states, in the crate's `*_truncated` plus
//! `omitted_*_lower_bound` convention, what the limits removed.
//!
//! # Determinism
//!
//! Two explanations built from the same inputs serialize to byte-identical
//! JSON. Nothing in the serialized model derives from a process-local counter,
//! an address, a clock, or an iteration order over a hash container: node order
//! is producer order, and a node identifier is a hash of the node's structural
//! position, its own content, and its children's identifiers.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

use brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed as write_field;

use crate::definition::{PolicyAnalysisType, PolicyId};
use crate::finding::{PolicyIncompleteReason, PolicySourceLocation};
use crate::identity::PolicySemanticHash;

use brokk_bifrost_analysis::analyzer::semantic_model::{
    PendingSemanticPackAcquisition, SemanticModelInput, SemanticModelOverlayStatus,
};
use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, IAnalyzer};

/// The versioned format tag every explanation document carries.
///
/// `v2` added the `effect_derivation` node kind and the `workspace_generation`
/// field (issue 3207). Both were additive, but a node kind that names an
/// analysis derivation is exactly what a consumer of the effect reference
/// policy switches on, so this one is versioned rather than folded into `v1`
/// the way `relation_binding` and `derivation` were.
pub use brokk_bifrost_policy_api::{
    ExplainError, ExplanationBudgetLimit, ExplanationGeneration, ExplanationGenerationParseError,
    ExplanationLimits, ExplanationNode, ExplanationNodeId, ExplanationNodeKind, ExplanationOutcome,
    ExplanationPosition, ExplanationQuestion, ExplanationSubject, ExplanationTruncation,
    POLICY_EXPLANATION_FORMAT, PolicyExplanation,
};

/// Domain separator for node identifiers. Changing the node encoding requires
/// changing this string and the format tag together.
const NODE_ID_DOMAIN: &[u8] = b"bifrost-policy-explanation-node/v1";

/// Bytes retained from a SHA-256 node digest. 128 bits is far past the
/// collision budget of a tree bounded at a few hundred nodes.
const NODE_ID_BYTES: usize = 16;

pub use brokk_bifrost_policy_api::{
    NEAR_MISS_ADAPTER_ANALYSIS_TYPES, WHY_ADAPTER_ANALYSIS_TYPES, WHY_NOT_ADAPTER_ANALYSIS_TYPES,
};

/// The limits an explanation adapter answers under, together with the pin
/// that holds the publication their status describes.
pub(super) struct AdapterSemanticModels<'a> {
    limits: Cow<'a, ExplanationLimits>,
    _pin: Option<AnalyzerQueryScope<'a>>,
}

impl AdapterSemanticModels<'_> {
    pub(super) fn limits(&self) -> &ExplanationLimits {
        &self.limits
    }
}

pub(super) trait ExplanationLimitsExt {
    fn stating_semantic_models_of<'a>(
        &'a self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Result<AdapterSemanticModels<'a>, ExplainError>;
}

impl ExplanationLimitsExt for ExplanationLimits {
    /// The limits an adapter answers under. A host entry point has already
    /// stated its captured activation and pinned that publication. A caller
    /// that invokes an adapter directly gets the status of the publication
    /// `analyzer` serves now, and that publication stays pinned until the
    /// returned value drops, so the status describes the model set the
    /// answer is computed with.
    ///
    /// # Errors
    ///
    /// [`ExplainError::ModelFree`] when no activation applies to this operation.
    /// [`ExplainError::PolicyUnavailable`] when the question scope cannot be
    /// opened, as for a host question.
    fn stating_semantic_models_of<'a>(
        &'a self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Result<AdapterSemanticModels<'a>, ExplainError> {
        let read = super::activation_read_for_explanation(analyzer)?;
        if self.has_semantic_models() {
            return Ok(AdapterSemanticModels {
                limits: Cow::Borrowed(self),
                _pin: None,
            });
        }
        let pin = super::value_flow_question_scope(
            analyzer,
            SemanticModelInput::Activation(read.clone()),
        )?;
        Ok(AdapterSemanticModels {
            limits: Cow::Owned(self.under_semantic_models(read.status())),
            _pin: Some(pin),
        })
    }
}

/// An unbounded node under construction. Producers build these freely; the
/// limits are applied once, in [`build_explanation`].
#[derive(Debug, Clone)]
pub(super) struct RawNode {
    pub(super) kind: ExplanationNodeKind,
    pub(super) outcome: ExplanationOutcome,
    pub(super) label: String,
    pub(super) expected: Option<String>,
    pub(super) actual: Option<String>,
    pub(super) location: Option<PolicySourceLocation>,
    pub(super) reasons: Vec<PolicyIncompleteReason>,
    pub(super) children: Vec<RawNode>,
    /// Set by a producer when the *source* it projected was itself truncated,
    /// for example a finding whose retained provenance was cut short. The
    /// limits below may add to it; they never clear it.
    pub(super) children_truncated: bool,
    pub(super) omitted_children_lower_bound: u64,
}

impl RawNode {
    pub(super) fn new(
        kind: ExplanationNodeKind,
        outcome: ExplanationOutcome,
        label: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            outcome,
            label: label.into(),
            expected: None,
            actual: None,
            location: None,
            reasons: Vec::new(),
            children: Vec::new(),
            children_truncated: false,
            omitted_children_lower_bound: 0,
        }
    }

    #[must_use]
    pub(super) fn with_expected(mut self, expected: impl Into<String>) -> Self {
        self.expected = Some(expected.into());
        self
    }

    #[must_use]
    pub(super) fn with_actual(mut self, actual: impl Into<String>) -> Self {
        self.actual = Some(actual.into());
        self
    }

    #[must_use]
    pub(super) fn with_location(mut self, location: Option<PolicySourceLocation>) -> Self {
        self.location = location;
        self
    }

    #[must_use]
    pub(super) fn with_reasons(mut self, mut reasons: Vec<PolicyIncompleteReason>) -> Self {
        reasons.sort();
        reasons.dedup();
        self.reasons = reasons;
        self
    }

    #[must_use]
    pub(super) fn with_source_truncation(mut self, truncated: bool, omitted: u64) -> Self {
        self.children_truncated |= truncated;
        self.omitted_children_lower_bound =
            self.omitted_children_lower_bound.saturating_add(omitted);
        self
    }

    pub(super) fn push_child(&mut self, child: Self) {
        self.children.push(child);
    }

    fn subtree_nodes(&self) -> u64 {
        self.children.iter().fold(1, |total, child| {
            total.saturating_add(child.subtree_nodes())
        })
    }

    fn subtree_depth(&self) -> usize {
        1 + self
            .children
            .iter()
            .map(Self::subtree_depth)
            .max()
            .unwrap_or(0)
    }

    fn own_bytes(&self) -> usize {
        size_of::<ExplanationNode>()
            .saturating_add(self.label.len())
            .saturating_add(self.expected.as_ref().map_or(0, String::len))
            .saturating_add(self.actual.as_ref().map_or(0, String::len))
            .saturating_add(self.location.as_ref().map_or(0, |location| {
                size_of::<PolicySourceLocation>().saturating_add(location.path().len())
            }))
            .saturating_add(
                self.reasons
                    .len()
                    .saturating_mul(size_of::<PolicyIncompleteReason>()),
            )
    }

    fn subtree_bytes(&self) -> u64 {
        self.children.iter().fold(
            u64::try_from(self.own_bytes()).unwrap_or(u64::MAX),
            |total, child| total.saturating_add(child.subtree_bytes()),
        )
    }
}

/// Apply the limits, then mint identifiers.
pub(super) fn build_explanation(
    question: ExplanationQuestion,
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    subject: ExplanationSubject,
    mut root: RawNode,
    limits: &ExplanationLimits,
) -> Result<PolicyExplanation, ExplainError> {
    if limits.max_nodes() == 0 {
        return Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::Nodes,
        });
    }
    if limits.max_depth() == 0 {
        return Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::Depth,
        });
    }
    let mut bounded = Bounded {
        limits,
        nodes_used: 0,
        bytes_used: 0,
        truncation: ExplanationTruncation::default(),
    };
    // The status is charged first and is never dropped: a document that cannot
    // hold it is an error, not a silent omission.
    let semantic_models = bounded_semantic_models(limits, &mut |bytes| {
        bounded.truncation.omit_text_bytes(bytes);
    });
    bounded.bytes_used = status_bytes(&semantic_models);
    if bounded.bytes_used > limits.max_retained_bytes() {
        return Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::RetainedBytes,
        });
    }
    // Project the gap before retention and before identifiers exist, so the
    // identifiers and the root outcome describe the projected tree.
    if let Some(cause) = semantic_models_cause(limits) {
        project_model_gap(&mut root, &cause);
    }
    let outcome = root.outcome;
    let Some(retained) = bounded.retain(root, 1) else {
        return Err(ExplainError::BudgetExhausted {
            limit: ExplanationBudgetLimit::RetainedBytes,
        });
    };
    let truncation = bounded.truncation;
    let node_count = u64::try_from(bounded.nodes_used).unwrap_or(u64::MAX);
    let root = assign_ids(retained, &mut Vec::new());
    Ok(PolicyExplanation::from_parts(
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
    ))
}

/// The cause to state when the question's activation is not model-complete.
pub(super) fn semantic_models_cause(limits: &ExplanationLimits) -> Option<String> {
    limits.semantic_models().cause()
}

/// Cut every string of the status to `max_text_bytes`, recording the bytes.
pub(super) fn bounded_semantic_models(
    limits: &ExplanationLimits,
    omit_text_bytes: &mut dyn FnMut(u64),
) -> SemanticModelOverlayStatus {
    let mut cut = |text: &mut String| {
        omit_text_bytes(truncate_text_to(text, limits.max_text_bytes()));
    };
    let mut status = limits.semantic_models().clone();
    match &mut status {
        SemanticModelOverlayStatus::Ready | SemanticModelOverlayStatus::NoModels => {}
        SemanticModelOverlayStatus::Pending {
            pending_acquisitions,
            shipped_pack_acquisition,
            ..
        } => {
            for pending in pending_acquisitions {
                cut(&mut pending.ecosystem);
                cut(&mut pending.dependency_id);
            }
            if let Some(shipped) = shipped_pack_acquisition {
                cut(shipped);
            }
        }
        SemanticModelOverlayStatus::Partial { reasons } => reasons.iter_mut().for_each(cut),
        SemanticModelOverlayStatus::Unavailable { reason, .. } => cut(reason),
    }
    status
}

/// The extra bytes a gap-bearing status adds to the document. A complete status
/// is a fixed tag and adds nothing, so an ordinary answer's budget is unchanged.
pub(super) fn status_bytes(status: &SemanticModelOverlayStatus) -> usize {
    if status.is_model_complete() {
        return 0;
    }
    size_of::<SemanticModelOverlayStatus>().saturating_add(match status {
        SemanticModelOverlayStatus::Ready | SemanticModelOverlayStatus::NoModels => 0,
        SemanticModelOverlayStatus::Pending {
            pending_acquisitions,
            shipped_pack_acquisition,
            ..
        } => pending_acquisitions
            .iter()
            .map(|pending| {
                size_of::<PendingSemanticPackAcquisition>()
                    .saturating_add(pending.ecosystem.len())
                    .saturating_add(pending.dependency_id.len())
            })
            .fold(0usize, usize::saturating_add)
            .saturating_add(shipped_pack_acquisition.as_ref().map_or(0, String::len)),
        SemanticModelOverlayStatus::Partial { reasons } => reasons
            .iter()
            .map(|reason| size_of::<String>().saturating_add(reason.len()))
            .fold(0usize, usize::saturating_add),
        SemanticModelOverlayStatus::Unavailable { reason, .. } => reason.len(),
    })
}

/// Make every conclusion that may depend on models `unknown` (#13182).
///
/// Independence from models is not proved, so every failed node becomes
/// unknown with the partial-discovery reason, the root becomes unknown, and a
/// leading coverage obligation names the cause. Satisfied nodes (source facts,
/// rows the analysis did find) keep their outcome. The walk uses an explicit
/// stack.
fn project_model_gap(root: &mut RawNode, cause: &str) {
    let mark = |node: &mut RawNode| {
        if !node
            .reasons
            .contains(&PolicyIncompleteReason::PartialDiscovery)
        {
            node.reasons.push(PolicyIncompleteReason::PartialDiscovery);
            node.reasons.sort();
        }
    };
    let mut stack = vec![&mut *root];
    while let Some(node) = stack.pop() {
        if node.outcome == ExplanationOutcome::Failed {
            node.outcome = ExplanationOutcome::Unknown;
            mark(node);
        }
        stack.extend(node.children.iter_mut());
    }
    root.outcome = ExplanationOutcome::Unknown;
    mark(root);
    let mut obligation = RawNode::new(
        ExplanationNodeKind::CoverageObligation,
        ExplanationOutcome::Unknown,
        "semantic_model_activation",
    )
    .with_expected("the semantic models selected for this workspace are active")
    .with_actual(cause)
    .with_reasons(vec![PolicyIncompleteReason::PartialDiscovery]);
    obligation.location = None;
    root.children.insert(0, obligation);
}

/// A node that survived the limits but has no identifier yet.
#[derive(Debug)]
struct RetainedRaw {
    kind: ExplanationNodeKind,
    outcome: ExplanationOutcome,
    label: String,
    expected: Option<String>,
    actual: Option<String>,
    location: Option<PolicySourceLocation>,
    reasons: Vec<PolicyIncompleteReason>,
    children: Vec<RetainedRaw>,
    children_truncated: bool,
    omitted_children_lower_bound: u64,
}

struct Bounded<'a> {
    limits: &'a ExplanationLimits,
    nodes_used: usize,
    bytes_used: usize,
    truncation: ExplanationTruncation,
}

impl Bounded<'_> {
    /// Retain one node and, recursively, as much of its subtree as the limits
    /// allow. Returns `None` when this node itself could not be retained; the
    /// caller then records the loss against its own child counters.
    fn retain(&mut self, mut node: RawNode, depth: usize) -> Option<RetainedRaw> {
        if depth > self.limits.max_depth() {
            self.truncation.omit_nodes(node.subtree_nodes());
            self.truncation.omit_depth_levels(
                u64::try_from(
                    depth
                        .saturating_add(node.subtree_depth())
                        .saturating_sub(1)
                        .saturating_sub(self.limits.max_depth()),
                )
                .unwrap_or(u64::MAX),
            );
            return None;
        }
        if self.nodes_used >= self.limits.max_nodes() {
            self.truncation.omit_nodes(node.subtree_nodes());
            return None;
        }
        self.truncate_text(&mut node.label);
        if let Some(expected) = node.expected.as_mut() {
            self.truncate_text(expected);
        }
        if let Some(actual) = node.actual.as_mut() {
            self.truncate_text(actual);
        }
        let own_bytes = node.own_bytes();
        if self.bytes_used.saturating_add(own_bytes) > self.limits.max_retained_bytes() {
            self.truncation.omit_nodes(node.subtree_nodes());
            self.truncation.omit_bytes(node.subtree_bytes());
            return None;
        }
        self.nodes_used = self.nodes_used.saturating_add(1);
        self.bytes_used = self.bytes_used.saturating_add(own_bytes);

        let mut children_truncated = node.children_truncated;
        let mut omitted_children = node.omitted_children_lower_bound;
        let mut children = Vec::new();
        for (index, child) in node.children.into_iter().enumerate() {
            if index >= self.limits.max_children_per_node() {
                children_truncated = true;
                omitted_children = omitted_children.saturating_add(1);
                self.truncation.omit_nodes(child.subtree_nodes());
                continue;
            }
            match self.retain(child, depth.saturating_add(1)) {
                Some(child) => children.push(child),
                None => {
                    children_truncated = true;
                    omitted_children = omitted_children.saturating_add(1);
                }
            }
        }
        Some(RetainedRaw {
            kind: node.kind,
            outcome: node.outcome,
            label: node.label,
            expected: node.expected,
            actual: node.actual,
            location: node.location,
            reasons: node.reasons,
            children,
            children_truncated,
            omitted_children_lower_bound: omitted_children,
        })
    }

    fn truncate_text(&mut self, text: &mut String) {
        let omitted = truncate_text_to(text, self.limits.max_text_bytes());
        self.truncation.omit_text_bytes(omitted);
    }
}

/// Cut `text` to at most `max_bytes`, never inside a UTF-8 sequence, and
/// report how many bytes went. Shared by the node tree and the near-miss
/// ranking so both spell the `max_text_bytes` bound the same way.
pub(super) fn truncate_text_to(text: &mut String, max_bytes: usize) -> u64 {
    if text.len() <= max_bytes {
        return 0;
    }
    let mut cut = max_bytes;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let omitted = u64::try_from(text.len().saturating_sub(cut)).unwrap_or(u64::MAX);
    text.truncate(cut);
    omitted
}

fn assign_ids(mut node: RetainedRaw, path: &mut Vec<u32>) -> ExplanationNode {
    let raw_children = std::mem::take(&mut node.children);
    let mut children = Vec::with_capacity(raw_children.len());
    for (index, child) in raw_children.into_iter().enumerate() {
        path.push(u32::try_from(index).unwrap_or(u32::MAX));
        children.push(assign_ids(child, path));
        path.pop();
    }
    let id = node_id(path, &node, &children);
    ExplanationNode::from_parts(
        id,
        node.kind,
        node.outcome,
        node.label,
        node.expected,
        node.actual,
        node.location,
        node.reasons,
        children,
        node.children_truncated,
        node.omitted_children_lower_bound,
    )
}

fn node_id(path: &[u32], node: &RetainedRaw, children: &[ExplanationNode]) -> ExplanationNodeId {
    let mut hasher = Sha256::new();
    hasher.update(NODE_ID_DOMAIN);
    write_len(&mut hasher, path.len());
    for index in path {
        hasher.update(index.to_be_bytes());
    }
    write_field(&mut hasher, node.kind.label().as_bytes());
    write_field(&mut hasher, node.outcome.label().as_bytes());
    write_field(&mut hasher, node.label.as_bytes());
    write_optional_field(&mut hasher, node.expected.as_deref());
    write_optional_field(&mut hasher, node.actual.as_deref());
    match &node.location {
        Some(location) => {
            hasher.update([1u8]);
            write_field(&mut hasher, location.path().as_bytes());
            match location.byte_span() {
                Some(span) => {
                    hasher.update([1u8]);
                    hasher.update(span.start().to_be_bytes());
                    hasher.update(span.end().to_be_bytes());
                }
                None => hasher.update([0u8]),
            }
            match location.region() {
                Some(region) => {
                    hasher.update([1u8]);
                    hasher.update(region.start_line().to_be_bytes());
                    hasher.update(region.start_column().to_be_bytes());
                    hasher.update(region.end_line().to_be_bytes());
                    hasher.update(region.end_column().to_be_bytes());
                }
                None => hasher.update([0u8]),
            }
        }
        None => hasher.update([0u8]),
    }
    write_len(&mut hasher, node.reasons.len());
    for reason in &node.reasons {
        write_field(&mut hasher, reason.label().as_bytes());
    }
    hasher.update([u8::from(node.children_truncated)]);
    hasher.update(node.omitted_children_lower_bound.to_be_bytes());
    write_len(&mut hasher, children.len());
    for child in children {
        hasher.update(child.id().as_bytes());
    }
    let digest = hasher.finalize();
    let mut id = [0u8; NODE_ID_BYTES];
    id.copy_from_slice(&digest[..NODE_ID_BYTES]);
    ExplanationNodeId::from_bytes(id)
}

fn write_len(hasher: &mut Sha256, len: usize) {
    hasher.update(u64::try_from(len).unwrap_or(u64::MAX).to_be_bytes());
}

fn write_optional_field(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1u8]);
            write_field(hasher, value.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}
