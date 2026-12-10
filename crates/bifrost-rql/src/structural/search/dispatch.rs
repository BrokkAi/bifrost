//! Pipeline execution for the `dispatch_outcome` and `dispatch_targets`
//! steps (issue #1477 Milestone 4).
//!
//! Both steps bridge one exact source position to
//! [`crate::analyzer::semantic::WorkspaceSemanticOracle::dispatch_at_source`]
//! and project its answer. Neither step re-derives dispatch: every retained
//! arm keeps the proof, completeness, and candidate coverage the neutral
//! dispatch oracle attached to it.
//!
//! `dispatch_outcome` is mandatory per input site. An unknown, unsupported,
//! over-budget, or cancelled dispatch still emits exactly one row carrying the
//! typed reason, so zero target rows can never be read as a proven-empty
//! target set. `dispatch_targets` emits zero or more rows and repeats the
//! site's coverage on each arm, so an arm alone is enough to reject an
//! exact-set claim.

use super::*;

use crate::analyzer::semantic::{
    CandidateCoverage, EvidenceCompleteness, ExactExternalProcedureTarget, ProofStatus,
    ResolverOwnedExternalCalleeIdentity, SemanticLocator, SemanticOutcome,
    UnmaterializedExternalTarget,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DispatchStatus {
    Resolved,
    Ambiguous,
    Unknown,
    Unsupported,
    Unproven,
    ExceededBudget,
    Cancelled,
}

impl DispatchStatus {
    pub(super) fn from_outcome<T>(outcome: &SemanticOutcome<T>) -> Self {
        match outcome {
            SemanticOutcome::Complete { .. } => Self::Resolved,
            SemanticOutcome::Ambiguous { .. } => Self::Ambiguous,
            SemanticOutcome::Unknown { .. } => Self::Unknown,
            SemanticOutcome::Unsupported { .. } => Self::Unsupported,
            SemanticOutcome::Unproven { .. } => Self::Unproven,
            SemanticOutcome::ExceededBudget { .. } => Self::ExceededBudget,
            SemanticOutcome::Cancelled { .. } => Self::Cancelled,
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Ambiguous => "ambiguous",
            Self::Unknown => "unknown",
            Self::Unsupported => "unsupported",
            Self::Unproven => "unproven",
            Self::ExceededBudget => "exceeded_budget",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Typed boundary vocabulary retained until the public row rendering boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DispatchBoundaryClass {
    External,
    Unmaterialized,
    Deferred,
    Unresolved,
    HierarchyUnenumerated,
    Truncated,
}

impl DispatchBoundaryClass {
    pub(super) fn from_kind(kind: &crate::analyzer::semantic::DispatchBoundaryKind) -> Self {
        use crate::analyzer::semantic::DispatchBoundaryKind;
        let class = match kind {
            DispatchBoundaryKind::External(_) => Self::External,
            DispatchBoundaryKind::Unmaterialized(_) => Self::Unmaterialized,
            DispatchBoundaryKind::Deferred { .. } => Self::Deferred,
            DispatchBoundaryKind::Unresolved => Self::Unresolved,
            DispatchBoundaryKind::HierarchyUnenumerated => Self::HierarchyUnenumerated,
            DispatchBoundaryKind::Truncated => Self::Truncated,
        };
        // Rows render `label()`; it must stay the oracle's public label.
        debug_assert_eq!(class.label(), kind.label());
        class
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::External => "external",
            Self::Unmaterialized => "unmaterialized",
            Self::Deferred => "deferred",
            Self::Unresolved => "unresolved",
            Self::HierarchyUnenumerated => "hierarchy_unenumerated",
            Self::Truncated => "truncated",
        }
    }

    /// Exact builtin literal receivers cannot dispatch to subclass overrides.
    pub(super) fn closes_for_exact_builtin_receiver(self) -> bool {
        match self {
            Self::Unresolved | Self::HierarchyUnenumerated | Self::Truncated => true,
            Self::External | Self::Unmaterialized | Self::Deferred => false,
        }
    }
}

/// Domain separator for one dispatch site's stable id.
const DISPATCH_SITE_ID_DOMAIN: &[u8] = b"bifrost.code_query.dispatch_site.v1";
/// Domain separator for one dispatch target arm's stable id.
const DISPATCH_TARGET_ID_DOMAIN: &[u8] = b"bifrost.code_query.dispatch_target.v1";
/// Domain separator for one dispatch arm's semantic target identity.
const DISPATCH_TARGET_IDENTITY_DOMAIN: &[u8] = b"bifrost.code_query.dispatch_target_identity.v1";
/// Domain separator for one dispatch arm's lever-independent selection key.
const DISPATCH_TARGET_SELECTION_DOMAIN: &[u8] = b"bifrost.code_query.dispatch_target_selection.v1";

/// One bounded-dispatch answer for one exact source position, shared by the
/// site's outcome row and each of its target rows.
#[derive(Debug, Clone)]
pub(super) struct DispatchSiteValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) site_id: String,
    pub(super) site_ast_id: Option<String>,
    /// The innermost declaration enclosing the site. A policy finding on one
    /// of the site's target rows is owned by it, so the finding id names the
    /// site by declaration and occurrence, never by byte position (#12029).
    pub(super) enclosing: Option<CodeUnit>,
    pub(super) answer: Arc<DispatchSiteAnswer>,
}

impl DispatchSiteValue {
    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }
}

/// One retained dispatch arm of one site.
#[derive(Debug, Clone)]
pub(super) struct DispatchTargetValue {
    pub(super) site: DispatchSiteValue,
    /// Exact structural root whose traversal reached this arm.
    pub(super) root_id: String,
    pub(super) ordinal: usize,
}

impl DispatchTargetValue {
    pub(super) fn file(&self) -> &ProjectFile {
        self.site.file()
    }

    pub(super) fn arm(&self) -> &DispatchArm {
        &self.site.answer.arms[self.ordinal]
    }

    pub(super) fn id(&self) -> String {
        let mut digest = LengthDelimitedDigest::new(DISPATCH_TARGET_ID_DOMAIN);
        digest.push(self.site.site_id.as_bytes());
        digest.push(&self.ordinal.to_le_bytes());
        digest.push(self.arm().target_id.as_bytes());
        digest.finish().to_string()
    }

    /// The arm's target as the source names it: its semantic locator.
    ///
    /// Unlike [`Self::id`], it leaves out the site, the arm ordinal and the
    /// target's artifact fingerprint. The fingerprint folds the adapter
    /// semantics and semantic IR versions, so a cache-identity lever token
    /// rotates it with no change to the analyzed code, and the site id hashes
    /// the site's byte range. A policy finding anchored on this arm keeps its
    /// id across both: it names the site by its enclosing declaration, its
    /// source text and its occurrence there instead (#12029).
    pub(super) fn selection_key(&self) -> String {
        let arm = self.arm();
        let mut digest = LengthDelimitedDigest::new(DISPATCH_TARGET_SELECTION_DOMAIN);
        match &arm.target_locator {
            Some(locator) => {
                digest.push(b"locator");
                semantic::push_locator_bytes(&mut digest, locator);
            }
            None => {
                digest.push(b"path");
                digest.push(arm.target_path.as_bytes());
            }
        }
        digest.finish().to_string()
    }
}

/// The value domain the `dispatch_outcome.outcome` row field publishes. The
/// labels are minted by the semantic seam's own outcome match rather than by a
/// typed vocabulary, so the set is recorded here beside the field that carries
/// it (issue #2515).
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::DISPATCH_OUTCOME_LABELS;

/// The value domain the `dispatch_target.dispatch` row field publishes, minted
/// by [`DispatchSiteAnswer::dispatch_label`].
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::DISPATCH_ARM_LABELS;

/// One site's dispatch answer, already reduced to the row vocabulary.
///
/// Every field is the oracle's own statement. Nothing here is re-derived from
/// source text, and no absence is converted into a claim.
#[derive(Debug, Clone)]
pub(super) struct DispatchSiteAnswer {
    pub(super) outcome: &'static str,
    pub(super) status: DispatchStatus,
    pub(super) coverage: CandidateCoverage,
    /// Detailed oracle reasons retained for source-attributed effect diagnostics.
    pub(super) coverage_reasons: Vec<String>,
    pub(super) call_site_count: usize,
    pub(super) semantic_unsupported: Option<&'static str>,
    pub(super) exceeded_limit: Option<&'static str>,
    pub(super) arms: Vec<DispatchArm>,
    /// Exact semantic owner of every source observation. Arms retain their
    /// ordinal into this list, so consumers never infer ownership from lexical
    /// containment.
    pub(super) call_contexts: Vec<DispatchCallContext>,
    /// The boundary kinds the answer published that name no target at all,
    /// in publication order.
    ///
    /// Such a boundary carries no locator, so it cannot become an arm and
    /// leaves no trace in `arms`. A consumer that reasons over the arm set
    /// would otherwise read the set as the whole answer; this is what says the
    /// oracle also found something it could not name (#2579). The kind is
    /// retained rather than a bare count because the kinds are not
    /// interchangeable: one `unresolved` residual is what an authored contract
    /// claim can discharge (#2371), while `truncated` and `external` without a
    /// locator name nothing any content can address.
    pub(super) unnamed_boundaries: Vec<DispatchBoundaryClass>,
    pub(super) has_unnamed_external_import_boundary: bool,
    pub(super) has_consulted_import_gap: bool,
    /// The lookup stopped at the deterministic Python receiver-prefix bound.
    /// The cause is content, but the answer is not a clean absence.
    pub(super) has_receiver_prefix_bound: bool,
    /// The dispatch stopped for an operational cause (snapshot, provider,
    /// budget or cancellation), not for what the source contains. The
    /// oracle publishes that stop as an unnamed `unresolved` boundary, which
    /// is indistinguishable by class from the ordinary external residual an
    /// authored summary may discharge, so the cause is kept here (#8971).
    pub(super) has_operational_stop: bool,
    /// Exact callee-token answer the first dispatch already resolved, when the
    /// source projection retained exactly one observation for this site. A
    /// consumer that can prove the same request/source/capture may use it
    /// instead of resolving the callee token a second time.
    pub(super) callee_binding:
        Option<Box<brokk_bifrost_analysis::analyzer::usages::call_relations::CalleeTokenBinding>>,
    /// Whether every retained dispatch boundary is a proven external target:
    /// no truncated, unresolved or hierarchy-unenumerated boundary; every
    /// boundary proven; every boundary that names no target external; and no
    /// consulted import gap.
    ///
    /// The lookup status can leave `coverage` Open for an ordinary external
    /// call whose workspace definition lookup found nothing. That is not a
    /// possible missing callee, so a consumer may treat the arm set as the
    /// whole answer when this holds even though coverage is Open. Unlike
    /// `unnamed_boundaries`, the raw boundaries retain each proof, so this is
    /// not re-derived from the lossy class projection.
    pub(super) residual_proven_external: bool,
}

impl DispatchSiteAnswer {
    /// A source span can correspond to several cleanup copies of one call.
    pub(super) fn enclosing_callable(&self) -> Option<String> {
        let mut callers = self
            .call_contexts
            .iter()
            .map(|context| context.caller.as_ref());
        let caller = callers.next()??;
        (caller.is_callable() && callers.all(|candidate| candidate == Some(caller)))
            .then(|| caller.fq_name().to_string())
            .filter(|name| {
                brokk_bifrost_rql_api::structural::results::valid_gap_site_callable(name)
            })
    }

    /// The answer for a site whose dispatch never ran to a published result.
    /// It states the typed reason and retains no arm.
    pub(super) fn interrupted(
        status: DispatchStatus,
        semantic_unsupported: Option<&'static str>,
        exceeded_limit: Option<&'static str>,
    ) -> Self {
        Self {
            outcome: status.label(),
            status,
            coverage: CandidateCoverage::Open,
            coverage_reasons: Vec::new(),
            call_site_count: 0,
            semantic_unsupported,
            exceeded_limit,
            arms: Vec::new(),
            call_contexts: Vec::new(),
            // An interrupted dispatch published no boundary set at all, so it
            // states no residual either; the interruption is the reason.
            unnamed_boundaries: Vec::new(),
            has_unnamed_external_import_boundary: false,
            has_consulted_import_gap: false,
            has_receiver_prefix_bound: false,
            // An interruption is an operational stop: its empty boundary set
            // must never discharge a residual.
            has_operational_stop: true,
            callee_binding: None,
            // An interrupted dispatch published no boundary set at all, so it
            // proves no external residual.
            residual_proven_external: false,
        }
    }

    /// `proven_dispatch` only for a proven, complete arm inside an exhaustive
    /// set. Every other combination stays `may_dispatch`; the three axes are
    /// published separately so an assertion can also read the exact one that
    /// kept the arm open.
    pub(super) fn dispatch_label(&self, arm: &DispatchArm) -> &'static str {
        if self.coverage.is_exhaustive()
            && arm.proof == DispatchProof::Proven
            && arm.completeness == DispatchCompleteness::Complete
        {
            "proven_dispatch"
        } else {
            "may_dispatch"
        }
    }
}

/// Whether every retained boundary is a proven external target, so the
/// visible arm set may be read as the whole dispatch answer without relying on
/// the lookup status. Reads the raw boundaries, each with its own proof,
/// rather than the lossy unnamed-boundary class projection.
pub(super) fn residual_is_proven_external<'a>(
    boundaries: impl IntoIterator<Item = &'a crate::analyzer::semantic::DispatchBoundary>,
    has_consulted_import_gap: bool,
) -> bool {
    use crate::analyzer::semantic::DispatchBoundaryKind;
    if has_consulted_import_gap {
        return false;
    }
    boundaries.into_iter().all(|boundary| {
        !matches!(
            boundary.kind,
            DispatchBoundaryKind::Truncated
                | DispatchBoundaryKind::Unresolved
                | DispatchBoundaryKind::HierarchyUnenumerated
        ) && matches!(boundary.proof, ProofStatus::Proven)
            && (boundary.kind.target_locator().is_some()
                || matches!(boundary.kind, DispatchBoundaryKind::External(_)))
    })
}

/// One dispatch arm: a materialized candidate, or a boundary that names a
/// target the workspace does not materialize.
#[derive(Debug, Clone)]
pub(super) struct DispatchArm {
    pub(super) call_context: usize,
    /// Exact source-backed target retained without pinning its artifact.
    pub(super) target_kind: Option<crate::analyzer::semantic::ProcedureKind>,
    pub(super) target_procedure:
        Option<brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey>,
    /// The exact selected semantic locator. A local source procedure has no
    /// indexed CodeUnit, so its durable key and locator remain the typed join.
    pub(super) target_locator: Option<SemanticLocator>,
    /// The oracle's complete typed boundary, independent of its row label.
    pub(super) boundary: Option<crate::analyzer::semantic::DispatchBoundaryKind>,
    /// Canonical execution timing for this particular target arm. A targeted
    /// deferred boundary can weaken the source call's timing without weakening
    /// ordinary or independently spawned arms at the same source site.
    pub(super) execution_timing: crate::analyzer::semantic::ExecutionTiming,
    pub(super) target_id: String,
    pub(super) target_path: String,
    pub(super) target_unit: Option<CodeUnit>,
    /// Resolver-owned owner/member identity retained independently of whether
    /// the external procedure has an artifact-backed exact target.
    pub(super) external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
    /// The resolver's exact semantic-pack declaration, including the
    /// structured overload contract. Retained so other call relations consume
    /// the same target answer and identity instead of repeating pack lookup or
    /// reconstructing an overload from a display symbol.
    pub(super) exact_external_target: Option<ExactExternalProcedureTarget>,
    /// The resolver's canonical identity for a fully-qualified callee that
    /// never materializes to an artifact (#1978), when this arm names one.
    ///
    /// It is the only handle a consumer has on an arm whose `target_unit` is
    /// `None`: the workspace holds no declaration to key a semantic-model
    /// lookup from, but `(language, owner FQN, member, receiver, arity)` still
    /// selects an activated authored summary for the member. Retained here
    /// rather than re-derived from `target_path`, which is a synthetic
    /// provenance path and carries no member identity at all.
    pub(super) unmaterialized_target: Option<UnmaterializedExternalTarget>,
    pub(super) proof: DispatchProof,
    /// The oracle demoted a statically bound body because an open receiver
    /// may dispatch to an override. An exact receiver proof may close it.
    pub(super) override_demoted: bool,
    /// The selected procedure is a static member. It has no dynamic receiver
    /// dispatch, so open-receiver evidence cannot weaken its exact selection.
    pub(super) static_member: bool,
    pub(super) completeness: DispatchCompleteness,
    pub(super) boundary_kind: Option<DispatchBoundaryClass>,
    pub(super) boundary_reason: Option<crate::analyzer::semantic::DispatchBoundaryPartialCause>,
}

/// Whether one dispatch arm is proven. The rendered label is derived from the
/// variant, so a label and a flag cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DispatchProof {
    Proven,
    Unproven,
}

impl DispatchProof {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Unproven => "unproven",
        }
    }
}

impl From<&ProofStatus> for DispatchProof {
    fn from(status: &ProofStatus) -> Self {
        match status {
            ProofStatus::Proven => Self::Proven,
            ProofStatus::Unproven(_) => Self::Unproven,
        }
    }
}

/// Whether one dispatch arm's evidence is complete; see [`DispatchProof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DispatchCompleteness {
    Complete,
    Partial,
}

impl DispatchCompleteness {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
        }
    }
}

impl From<&EvidenceCompleteness> for DispatchCompleteness {
    fn from(completeness: &EvidenceCompleteness) -> Self {
        match completeness {
            EvidenceCompleteness::Complete => Self::Complete,
            EvidenceCompleteness::Partial(_) => Self::Partial,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct DispatchCallContext {
    /// Exact semantic occurrence, including cleanup copies at one source span.
    pub(super) call: Option<brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey>,
    /// Positive resolver proof that a call-shaped expression is a conversion.
    pub(super) proven_non_callable: bool,
    pub(super) residuals: Vec<crate::analyzer::semantic::DispatchBoundaryKind>,
    /// Internal oracle proof; not a public row field.
    pub(super) member_receiver_preparation:
        Option<crate::analyzer::semantic::MemberReceiverPreparation>,
    /// Stable identity of the semantic procedure that owns this call site.
    /// Anonymous procedures share their enclosing declaration, so this is
    /// required when a query is scoped to one exact procedure row.
    pub(super) procedure_id: String,
    /// The smallest workspace declaration containing the semantic caller.
    /// Anonymous nested callables intentionally map to their lexical parent's
    /// declaration, so consumers must also require `caller_is_exact` before
    /// attributing execution to this unit.
    pub(super) caller: Option<CodeUnit>,
    /// Whether the semantic procedure's own anchor equals a range of `caller`.
    pub(super) caller_is_exact: bool,
    /// Residuals belonging to this exact observation, including cleanup copies.
    pub(super) unnamed_boundaries: Vec<DispatchBoundaryClass>,
}

/// Derive the dispatch answer for one pipeline input position and project the
/// requested rows.
///
/// `site_ast_id` is passed in when the input already carries an exact AST
/// identity (an occurrence row); otherwise it is derived from the same facts
/// arena the receiver rows use, so a dispatch row joins to an occurrence row
/// on `site_ast_id` without comparing text or ranges.
#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_expansions_for_input(
    analyzer: &dyn IAnalyzer,
    semantic: &mut SemanticQueryContext<'_>,
    traces: &[PipelineTrace],
    file: &ProjectFile,
    range: Range,
    known_ast_id: Option<String>,
    targets: bool,
    producer_unknown: Option<&mut bool>,
) -> Vec<PipelineExpansion> {
    let facts = coherent_trace_facts_for_file(traces, file);
    let Some((site_id, derived_ast_id)) = dispatch_site_identity(analyzer, file, range, facts)
    else {
        semantic.push_source_generation_changed(file);
        return Vec::new();
    };
    let (answer, incompleteness) = semantic.dispatch_at_source_with_cause(file, range);
    if incompleteness.execution_cause().is_some() {
        analyzer.mark_execution_dependent();
        semantic.join_reuse(EXECUTION_DEPENDENT);
    }
    let site = DispatchSiteValue {
        file: file.clone(),
        range,
        site_id,
        site_ast_id: known_ast_id.or(derived_ast_id),
        enclosing: analyzer.enclosing_code_unit(file, &range),
        answer: Arc::new(answer),
    };
    if targets && let Some(unknown) = producer_unknown {
        *unknown |= !site.answer.coverage.is_exhaustive()
            || !site.answer.unnamed_boundaries.is_empty()
            || !site.answer.coverage_reasons.is_empty()
            || site.answer.arms.iter().any(|arm| {
                arm.proof != DispatchProof::Proven
                    || arm.completeness != DispatchCompleteness::Complete
                    || arm.boundary.is_some()
            });
    }
    if !targets {
        return vec![pipeline_expansion(PipelineValue::DispatchOutcome(
            Box::new(site),
        ))];
    }
    if site.answer.has_unnamed_external_import_boundary {
        semantic.push_unnamed_external_boundary_diagnostic(file);
    }
    if site.answer.has_consulted_import_gap {
        semantic.push_consulted_import_gap_diagnostic(file);
    }
    if site.answer.has_receiver_prefix_bound {
        semantic.push_dispatch_partial_diagnostic(
            file,
            "dispatch stopped at the deterministic Python receiver-prefix bound",
        );
    }
    if site.answer.coverage == CandidateCoverage::Truncated {
        semantic.push_truncated_dispatch_targets_diagnostic(file, incompleteness);
    } else if site.answer.coverage == CandidateCoverage::Open
        && site.answer.arms.is_empty()
        && incompleteness.execution_cause().is_some()
    {
        semantic.push_interrupted_dispatch_targets_diagnostic(file, incompleteness);
    }
    // #18731: content Open residuals, whether empty or mixed, intentionally
    // emit no diagnostic until whole/sliced projection parity is fixed.
    (0..site.answer.arms.len())
        .map(|ordinal| {
            pipeline_expansion(PipelineValue::DispatchTarget(Box::new(
                DispatchTargetValue {
                    site: site.clone(),
                    root_id: site.site_id.clone(),
                    ordinal,
                },
            )))
        })
        .collect()
}

/// The stable identity of one dispatch site.
///
/// The digest mirrors the receiver-site recipe -- content identity plus the
/// exact byte range under an operation-specific domain -- so the two site
/// families are addressable the same way while staying distinct values, and
/// `site_ast_id` is minted by the exact function the receiver rows use.
pub(super) fn dispatch_site_identity(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    range: Range,
    facts: Option<&Arc<FileFacts>>,
) -> Option<(String, Option<String>)> {
    let variant = analyzer.selected_parse_variant(file)?;
    let content_identity = facts.map_or_else(
        || {
            analyzer.indexed_source(file).map(|source| {
                ContentIdentity::from_source_bytes(source.as_bytes(), file.language(), variant)
            })
        },
        |facts| Some(facts.source_identity()),
    );
    let mut digest = LengthDelimitedDigest::new(DISPATCH_SITE_ID_DOMAIN);
    match &content_identity {
        Some(identity) => digest.push(identity.as_bytes()),
        // The workspace can no longer read the file's exact bytes. Keep the id
        // total rather than dropping the mandatory row, and mark the gap so a
        // content-scoped id never collides with an unidentified one.
        None => digest.push(b"unindexed_source"),
    }
    digest.push(&range.start_byte.to_le_bytes());
    digest.push(&range.end_byte.to_le_bytes());
    let site_id = digest.finish().to_string();
    let site_ast_id = facts
        .zip(content_identity)
        .and_then(|(facts, identity)| receiver::site_ast_id_for_range(facts, identity, range));
    Some((site_id, site_ast_id))
}

/// The workspace declaration a dispatch target's semantic locator names, or
/// `None` when the workspace indexes no declaration covering it.
///
/// The lookup is structural. A declaration whose own range is exactly the
/// procedure's anchor span wins outright; otherwise the smallest declaration
/// whose range contains that span wins, which is the same containment rule the
/// enclosing-declaration projection uses. No name comparison happens here: a
/// span that a declaration owns is that declaration, whatever either is
/// spelled.
pub(super) fn declaration_at_locator(
    analyzer: &dyn IAnalyzer,
    locator: &SemanticLocator,
    file: &ProjectFile,
) -> Option<CodeUnit> {
    let span = locator.anchor().span();
    declaration_at_byte_range(
        analyzer,
        span.start_byte() as usize..span.end_byte() as usize,
        file,
    )
}

pub(super) fn declaration_at_byte_range(
    analyzer: &dyn IAnalyzer,
    range: std::ops::Range<usize>,
    file: &ProjectFile,
) -> Option<CodeUnit> {
    declaration_at_byte_range_charged(analyzer, range, file, |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible declaration selection")
}

/// Resolve one exact locator to exactly one declaration, with work admission.
/// Enclosing-only or ambiguous ranges do not prove the lock identity.
pub(super) fn declaration_at_locator_charged<F, E>(
    analyzer: &dyn IAnalyzer,
    locator: &SemanticLocator,
    file: &ProjectFile,
    declaration_names: &[crate::analyzer::languages::LockStorageDeclaration],
    charge: F,
) -> Result<Option<CodeUnit>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let span = locator.anchor().span();
    let start = span.start_byte() as usize;
    let end = span.end_byte() as usize;
    let mut charge = charge;
    charge(1)?;
    charge(declaration_names.len())?;
    let matching: Vec<_> = declaration_names
        .iter()
        .filter_map(|(name, declaration)| (*name == (start, end)).then_some(*declaration))
        .collect();
    let declarations = analyzer.get_declarations(file);
    charge(declarations.len())?;
    let mut selected = None;
    for unit in declarations {
        charge(1)?;
        if unit.is_synthetic() || unit.is_file_scope() {
            continue;
        }
        let ranges = analyzer.ranges_of(&unit);
        charge(ranges.len())?;
        charge(matching.len())?;
        if ranges
            .iter()
            .any(|range| matching.contains(&(range.start_byte, range.end_byte)))
        {
            match &selected {
                Some(previous) if previous != &unit => return Ok(None),
                None => selected = Some(unit),
                _ => {}
            }
        }
    }
    Ok(selected)
}

fn declaration_at_byte_range_charged<F, E>(
    analyzer: &dyn IAnalyzer,
    range: std::ops::Range<usize>,
    file: &ProjectFile,
    mut charge: F,
) -> Result<Option<CodeUnit>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    let start = range.start;
    let end = range.end;
    let mut enclosing: Option<(usize, CodeUnit)> = None;
    let declarations = analyzer.get_declarations(file);
    charge(declarations.len())?;
    for unit in declarations {
        charge(1)?;
        if unit.is_synthetic() || unit.is_file_scope() {
            continue;
        }
        let ranges = analyzer.ranges_of(&unit);
        charge(ranges.len())?;
        for range in ranges {
            charge(1)?;
            if range.start_byte == start && range.end_byte == end {
                return Ok(Some(unit));
            }
            if range.start_byte > start || range.end_byte < end {
                continue;
            }
            let width = range.end_byte - range.start_byte;
            if enclosing.as_ref().is_none_or(|(best, best_unit)| {
                width < *best || (width == *best && unit < *best_unit)
            }) {
                enclosing = Some((width, unit.clone()));
            }
        }
    }
    Ok(enclosing.map(|(_, unit)| unit))
}

/// The semantic identity of one dispatch arm's target.
///
/// The digest is over the target's artifact fingerprint (when the oracle names
/// one) and its semantic locator, never over an internal arena id.
pub(super) fn target_identity(
    artifact_fingerprint: Option<&str>,
    locator: &SemanticLocator,
) -> String {
    let mut digest = LengthDelimitedDigest::new(DISPATCH_TARGET_IDENTITY_DOMAIN);
    match artifact_fingerprint {
        Some(fingerprint) => {
            digest.push(b"artifact");
            digest.push(fingerprint.as_bytes());
        }
        None => digest.push(b"no_artifact"),
    }
    semantic::push_locator_bytes(&mut digest, locator);
    digest.finish().to_string()
}

#[cfg(test)]
mod residual_tests {
    use super::residual_is_proven_external;
    use crate::analyzer::semantic::{
        DispatchBoundary, DispatchBoundaryKind, EvidenceCompleteness, ProofStatus,
    };
    use brokk_bifrost_test_macros::hardwon;

    fn boundary(kind: DispatchBoundaryKind, proof: ProofStatus) -> DispatchBoundary {
        DispatchBoundary {
            kind,
            executed_external_target: None,
            from_import_boundary: false,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: None,
            proof,
            completeness: EvidenceCompleteness::Complete,
            partial_cause: None,
            provenance: Box::new([]),
        }
    }

    #[test]
    #[hardwon(
        "#13611: an unproven unnamed external boundary could suppress the unclassified-return diagnostic"
    )]
    fn residual_is_proven_external_requires_every_boundary_proven() {
        assert!(residual_is_proven_external(
            [&boundary(
                DispatchBoundaryKind::External(None),
                ProofStatus::Proven
            )],
            false
        ));
        assert!(!residual_is_proven_external(
            [&boundary(
                DispatchBoundaryKind::External(None),
                ProofStatus::Unproven("missing target identity".into())
            )],
            false
        ));
        assert!(!residual_is_proven_external(
            [&boundary(
                DispatchBoundaryKind::Unresolved,
                ProofStatus::Proven
            )],
            false
        ));
        assert!(!residual_is_proven_external(
            [&boundary(
                DispatchBoundaryKind::Truncated,
                ProofStatus::Proven
            )],
            false
        ));
        assert!(!residual_is_proven_external(
            [&boundary(
                DispatchBoundaryKind::External(None),
                ProofStatus::Proven
            )],
            true
        ));
    }
}
