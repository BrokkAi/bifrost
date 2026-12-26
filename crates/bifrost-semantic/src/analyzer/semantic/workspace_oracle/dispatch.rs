//! Exact, location-first workspace dispatch and candidate materialization.
//!
//! Control-flow stitching consumes the workspace-oracle facade; it does not
//! reach into the usage-graph dispatch resolver directly.

use std::cmp::Ordering;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::analyzer::semantic::FormalParameterPassingMode;

use crate::analyzer::semantic::lexical_definitions::FormalParameterSlot;

use crate::analyzer::semantic::CallSiteHandle;

use crate::analyzer::semantic::CallableTarget;

use crate::analyzer::semantic::CallableTargetResolution;

use brokk_bifrost_core::cancellation::CancellationToken;

use crate::analyzer::semantic::ContentIdentity;

use crate::analyzer::semantic::DeclarationSegment;

use crate::analyzer::semantic::DeclarationSegmentKind;

use crate::analyzer::semantic::DispatchBoundaryKind;

use crate::analyzer::semantic::DispatchCandidate;

use brokk_bifrost_core::analyzer::model::DispatchExtensibility;

use crate::analyzer::semantic::EvidenceCompleteness;

use crate::analyzer::semantic::ExactExternalFormalContract;

use crate::analyzer::semantic::ProcedureHandle;

use crate::analyzer::semantic::ProcedureKind;

use crate::analyzer::semantic::ProcedureSemantics;

use crate::analyzer::semantic::ProofStatus;

use crate::analyzer::semantic::SemanticArtifact;

use crate::analyzer::semantic::SemanticCallSite;

use crate::analyzer::semantic::SemanticCapability;

use crate::analyzer::semantic::SemanticEffect;

use crate::analyzer::semantic::SemanticGap;

use crate::analyzer::semantic::SemanticGapImpact;

use crate::analyzer::semantic::SemanticGapKind;

use crate::analyzer::semantic::SemanticGapSubject;

use crate::analyzer::semantic::SemanticLocator;

use crate::analyzer::semantic::SemanticOutcome;

use crate::analyzer::semantic::SemanticProviderError;

use crate::analyzer::semantic::SemanticRequest;

use crate::analyzer::semantic::SemanticRole;

use crate::analyzer::semantic::SemanticValueKind;

use crate::analyzer::semantic::SemanticWork;

use crate::analyzer::semantic::SourceAnchor;

use crate::analyzer::semantic::SourceMappingKind;

use crate::analyzer::semantic::SourcePosition;

use crate::analyzer::semantic::SourceSpan;

use crate::analyzer::semantic::StableDigest;

use crate::analyzer::semantic::ValueFlowKind;

use crate::analyzer::semantic::ValueId;

use brokk_bifrost_semantic_api::analyzer::semantic_model::ParameterPassingMode;

use brokk_bifrost_semantic_api::analyzer::semantic_model::Signature;

use crate::analyzer::semantic::trace::DispatchQuality;

use crate::analyzer::semantic::call_relations::CallRelationWork;

use brokk_bifrost_core::analyzer::usages::model::UsageProof;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::LanguageDialect;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

#[derive(Debug)]
#[doc(hidden)]
pub struct DispatchTargetGroup {
    #[doc(hidden)]
    pub representative: CodeUnit,
    #[doc(hidden)]
    pub proof: ProofStatus,
    #[doc(hidden)]
    pub completeness: EvidenceCompleteness,
    #[doc(hidden)]
    pub receiver_hint: bool,
    #[doc(hidden)]
    pub implementor_identity_partial: bool,
    #[doc(hidden)]
    pub native_incomplete_source_reason: Option<Box<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum MaterializationInterruption {
    Budget,
    Cancelled,
}

#[doc(hidden)]
pub fn materialization_interruption(
    quality: DispatchQuality,
    budget_exceeded: bool,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Option<MaterializationInterruption> {
    if quality == DispatchQuality::Cancelled || cancellation.is_cancelled() {
        Some(MaterializationInterruption::Cancelled)
    } else if budget_exceeded {
        Some(MaterializationInterruption::Budget)
    } else {
        None
    }
}

/// Walk one invocation's local callee value back to the unique call result it
/// derives from, requiring the path to cross a local binding.
///
/// Follow assignments, local bindings and uniquely defined Go assignment
/// conversions, which preserve a function value and its captured environment.
/// A callable creation, a loaded value, a callable reference, any
/// other flow kind, and any competing call result all refuse the walk instead
/// of choosing one producer. Requiring at least one `Local` edge keeps an
/// immediately invoked call result (`factory()()`) off this route, which
/// answers only the bound-and-then-invoked shape.
#[doc(hidden)]
pub fn returned_callable_producer(
    procedure: &ProcedureHandle,
    callee: ValueId,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Option<(CallSiteHandle, ValueId)>>, SemanticProviderError> {
    let semantics = procedure.semantics();
    let mut staged = crate::analyzer::semantic::workspace_oracle::common::WorkStager::new(request);
    let mut current = callee;
    let mut crossed_local_binding = false;
    let mut visited = HashSet::default();
    loop {
        if !visited.insert(current) {
            return Ok(finish_callable_producer_walk(request, staged, None));
        }
        let mut definition: Option<ValueId> = None;
        let mut definition_is_local = false;
        for point in semantics.points() {
            if request.cancellation.is_cancelled() {
                *request.budget = staged.budget;
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: staged.work,
                });
            }
            staged.charge_work(SemanticWork {
                program_points: 1,
                nested_entries: point.events.len(),
                ..SemanticWork::default()
            });
            for event in point.events.iter() {
                match &event.effect {
                    SemanticEffect::Assignment { target, value } if *target == current => {
                        if !semantics
                            .evidence_row(event.evidence)
                            .is_some_and(|evidence| {
                                evidence.proof == ProofStatus::Proven
                                    && evidence.completeness == EvidenceCompleteness::Complete
                            })
                            || definition.is_some_and(|existing| existing != *value)
                        {
                            return Ok(finish_callable_producer_walk(request, staged, None));
                        }
                        definition = Some(*value);
                    }
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local | ValueFlowKind::AddressOf,
                        source,
                        target,
                    } if *target == current => {
                        if !semantics
                            .evidence_row(event.evidence)
                            .is_some_and(|evidence| {
                                evidence.proof == ProofStatus::Proven
                                    && evidence.completeness == EvidenceCompleteness::Complete
                            })
                            || definition.is_some_and(|existing| existing != *source)
                        {
                            return Ok(finish_callable_producer_walk(request, staged, None));
                        }
                        definition = Some(*source);
                        definition_is_local = true;
                    }
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *target == current
                        && crate::analyzer::semantic::workspace_oracle::value_flow::is_go_assignment_conversion(semantics, *target) =>
                    {
                        let evidence = semantics.evidence_row(event.evidence).ok_or_else(|| {
                            SemanticProviderError::internal("conversion evidence is absent")
                        })?;
                        if evidence.proof != ProofStatus::Proven
                            || evidence.completeness != EvidenceCompleteness::Complete
                            || definition.is_some_and(|existing| existing != *source)
                        {
                            return Ok(finish_callable_producer_walk(request, staged, None));
                        }
                        definition = Some(*source);
                    }
                    SemanticEffect::ValueFlow { target, .. }
                    | SemanticEffect::MemoryLoad { result: target, .. }
                    | SemanticEffect::CallableCreation { result: target, .. }
                        if *target == current =>
                    {
                        return Ok(finish_callable_producer_walk(request, staged, None));
                    }
                    // An operand annotation with no proven target says only
                    // that the value is callable. It is not a competing
                    // definition of the value.
                    SemanticEffect::CallableReference { result, callable }
                        if *result == current =>
                    {
                        if matches!(
                            callable.targets,
                            CallableTargetResolution::Unknown
                                | CallableTargetResolution::Unsupported
                        ) {
                            continue;
                        }
                        return Ok(finish_callable_producer_walk(request, staged, None));
                    }
                    _ => {}
                }
            }
        }
        let mut producer: Option<CallSiteHandle> = None;
        for call_site in semantics.call_sites() {
            if request.cancellation.is_cancelled() {
                *request.budget = staged.budget;
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: staged.work,
                });
            }
            staged.charge_work(SemanticWork {
                call_sites: 1,
                ..SemanticWork::default()
            });
            if call_site
                .normal_result_values()
                .any(|result| result == current)
            {
                if producer.is_some() {
                    return Ok(finish_callable_producer_walk(request, staged, None));
                }
                producer = Some(procedure.call_site_handle(call_site.id).ok_or_else(|| {
                    SemanticProviderError::internal("semantic call site has no handle")
                })?);
            }
        }
        match (producer, definition) {
            (Some(producer), None) => {
                if !crossed_local_binding {
                    return Ok(finish_callable_producer_walk(request, staged, None));
                }
                return Ok(finish_callable_producer_walk(
                    request,
                    staged,
                    Some((producer, current)),
                ));
            }
            (None, Some(next)) => {
                crossed_local_binding |= definition_is_local;
                current = next;
            }
            _ => return Ok(finish_callable_producer_walk(request, staged, None)),
        }
    }
}

fn finish_callable_producer_walk(
    request: &mut SemanticRequest<'_>,
    staged: crate::analyzer::semantic::workspace_oracle::common::WorkStager,
    producer: Option<(CallSiteHandle, ValueId)>,
) -> SemanticOutcome<Option<(CallSiteHandle, ValueId)>> {
    *request.budget = staged.budget;
    SemanticOutcome::Complete {
        value: producer,
        work: staged.work,
    }
}

#[doc(hidden)]
pub fn exact_call_range(call: &CallSiteHandle) -> Result<Range, SemanticProviderError> {
    let semantic_call = call
        .procedure()
        .semantics()
        .call_site(call.id())
        .ok_or_else(|| SemanticProviderError::internal("semantic call-site handle is stale"))?;
    let mapping = call
        .procedure()
        .semantics()
        .source_mapping(semantic_call.source)
        .ok_or_else(|| {
            SemanticProviderError::internal("semantic call site has no source mapping")
        })?;
    let span = mapping.locator.anchor().span();
    Ok(Range {
        start_byte: span.start_byte() as usize,
        end_byte: span.end_byte() as usize,
        start_line: span.start().line() as usize,
        end_line: span.end().line() as usize,
    })
}

/// The formal parameter whose unchanged value `value` is on every execution.
///
/// Walks only uniquely proven identity-preserving definitions (assignments
/// and local value flow) backwards, and refuses at a value with two different
/// definitions or one produced by a load, a call or a callable. A callee value
/// with an origin is the parameter's callable; a receiver with an origin is
/// the object the caller bound to that parameter.
#[doc(hidden)]
pub fn parameter_origin(
    procedure: &ProcedureHandle,
    value: ValueId,
    request: &mut SemanticRequest<'_>,
) -> Result<SemanticOutcome<Option<u32>>, SemanticProviderError> {
    let semantics = procedure.semantics();
    let mut staged = crate::analyzer::semantic::workspace_oracle::common::WorkStager::new(request);
    let mut current = value;
    let mut visited = HashSet::default();
    loop {
        if !visited.insert(current) {
            break;
        }
        let mut definition = None;
        let mut refused = false;
        for point in semantics.points() {
            if request.cancellation.is_cancelled() {
                *request.budget = staged.budget;
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: staged.work,
                });
            }
            staged.charge_work(SemanticWork {
                program_points: 1,
                nested_entries: point.events.len(),
                ..SemanticWork::default()
            });
            for event in point.events.iter() {
                let source = match &event.effect {
                    SemanticEffect::Assignment { target, value } if *target == current => {
                        Some(*value)
                    }
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::Local | ValueFlowKind::AddressOf | ValueFlowKind::Parameter,
                        source,
                        target,
                    } if *target == current => Some(*source),
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::LanguageDefined,
                        source,
                        target,
                    } if *target == current
                        && crate::analyzer::semantic::workspace_oracle::value_flow::is_go_assignment_conversion(semantics, *target) =>
                    {
                        Some(*source)
                    }
                    SemanticEffect::ValueFlow { target, .. }
                    | SemanticEffect::MemoryLoad { result: target, .. }
                    | SemanticEffect::CallableCreation { result: target, .. }
                        if *target == current =>
                    {
                        refused = true;
                        None
                    }
                    SemanticEffect::CallableReference { result, callable }
                        if *result == current
                            && !matches!(
                                callable.targets,
                                CallableTargetResolution::Unknown
                                    | CallableTargetResolution::Unsupported
                            ) =>
                    {
                        refused = true;
                        None
                    }
                    _ => None,
                };
                if let Some(source) = source {
                    let evidence = semantics.evidence_row(event.evidence).ok_or_else(|| {
                        SemanticProviderError::internal("callback definition evidence is absent")
                    })?;
                    if evidence.proof != ProofStatus::Proven
                        || evidence.completeness != EvidenceCompleteness::Complete
                        || definition.is_some_and(|previous| previous != source)
                    {
                        refused = true;
                    }
                    definition = Some(source);
                }
            }
        }
        if refused {
            break;
        }
        if let Some(next) = definition {
            current = next;
            continue;
        }
        staged.charge_work(SemanticWork {
            values: semantics.values().len(),
            ..SemanticWork::default()
        });
        let ordinal = semantics.values().iter().find_map(|row| match row.kind {
            SemanticValueKind::Parameter { ordinal, .. } if row.id == current => Some(ordinal),
            _ => None,
        });
        *request.budget = staged.budget;
        return Ok(SemanticOutcome::Complete {
            value: ordinal,
            work: staged.work,
        });
    }
    *request.budget = staged.budget;
    Ok(SemanticOutcome::Complete {
        value: None,
        work: staged.work,
    })
}

/// Whether `BIFROST_DEBUG_CHA` asks for the class-hierarchy dispatch trace.
/// Read once: the trace is a development aid, and re-reading the environment on
/// every call site of a corpus run would dominate the measurement it exists to
/// take.
#[doc(hidden)]
pub fn debug_cha_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("BIFROST_DEBUG_CHA").is_some())
}

#[doc(hidden)]
pub fn closed_dispatch_discharges_gap(candidates: &[DispatchCandidate], gap: &SemanticGap) -> bool {
    gap.capability == SemanticCapability::DynamicDispatch
        && !candidates.is_empty()
        && candidates.iter().all(|candidate| {
            candidate
                .target()
                .semantics()
                .properties()
                .dispatch_extensibility
                == DispatchExtensibility::Closed
        })
}

#[doc(hidden)]
pub fn resolver_proven_external_static_dispatch_discharges_gap(
    resolver_proven_external_static: bool,
    gap: &SemanticGap,
) -> bool {
    (gap.capability == SemanticCapability::DynamicDispatch
        || (gap.capability == SemanticCapability::Calls
            && matches!(gap.subject, SemanticGapSubject::CallSite(_))))
        && matches!(
            gap.kind,
            SemanticGapKind::Unknown | SemanticGapKind::Unproven
        )
        && resolver_proven_external_static
}

/// Whether a retained candidate is a member callable, which is the only
/// callable an object receiver can select another body for.
///
/// The semantic model lowers a callable reached through a receiver as
/// [`ProcedureKind::Method`], including the out-of-line definition that
/// repeats its owner's qualified name through a namespace; a namespace or
/// file scope free function, where [`candidate_has_free_target`] answers
/// `false` because a namespace is not a type, lowers as a function. A free
/// function has no override set and the receiverless proof already covers its
/// exact call, so keeping this arm to members is what keeps the two proofs
/// from answering for each other. The other member kinds C++ can write --
/// constructors, operators, accessors -- keep the gap: their call sites are
/// not the plain member calls this proof is written for.
///
/// A Ruby constructor is the exception. Ruby has no construction syntax:
/// `Owner.new(...)` is a plain member call on the class object, and the
/// `initialize` it runs is selected by ordinary method lookup on the new
/// instance, so a closed proof of that call covers the constructor body
/// exactly as it covers any other member (#3494).
#[doc(hidden)]
pub fn candidate_is_type_owned_member(candidate: &DispatchCandidate) -> bool {
    match candidate.target().semantics().kind() {
        ProcedureKind::Method => true,
        ProcedureKind::Constructor => matches!(
            candidate.target().artifact().key().language(),
            LanguageDialect::Standard(Language::Ruby)
        ),
        _ => false,
    }
}

/// Whether a retained candidate's target is a *free* callable: one that no type
/// or namespace owns, so no override of it can exist to enumerate.
///
/// The obvious spelling is the procedure kind, and for adapters that lower
/// their file-scope declarations as `Function` (Python, PHP, JavaScript) it is
/// enough. Ruby lowers every `def` as `ProcedureKind::Method`, including a
/// top-level `def` that is not a member of anything, so the kind alone would
/// keep every Ruby call open forever (#2637). The declaration path answers the
/// real question the kind is standing in for: a callable whose enclosing
/// segments contain no `Type` and no `Namespace` is declared directly in the
/// file, so it has no owning class or module, so it has no override set that
/// the proven candidate list could be missing. A `def` inside a Ruby `class`
/// or `module` body carries that ancestor segment and stays open here, which
/// is exactly the case a subclass can override.
///
/// The invariant this relies on: a procedure's *own* trailing segment is never
/// `Type` or `Namespace` -- those kinds name containers, not callables -- so
/// scanning the whole path is the same test as scanning the ancestors.
#[doc(hidden)]
pub fn candidate_has_free_target(candidate: &DispatchCandidate) -> bool {
    matches!(
        candidate.target().semantics().kind(),
        ProcedureKind::Function | ProcedureKind::LocalFunction
    ) || candidate
        .target()
        .semantics()
        .locator()
        .declaration()
        .segments()
        .iter()
        .all(|segment| {
            !matches!(
                segment.kind(),
                DeclarationSegmentKind::Type | DeclarationSegmentKind::Namespace
            )
        })
}

#[doc(hidden)]
pub fn candidate_matches_declared_target(
    caller: &ProcedureHandle,
    candidate: &DispatchCandidate,
    target: &CallableTarget,
) -> bool {
    match target {
        // The descriptor must be freshly rebound and materialized before a
        // candidate can carry artifact-backed execution provenance. Ordinary
        // locator matching cannot establish that proof.
        CallableTarget::Artifact(_) => false,
        CallableTarget::Local(id) => {
            candidate.target().artifact().key() == caller.artifact().key()
                && candidate.target().id() == *id
        }
        CallableTarget::Unmaterialized(locator) | CallableTarget::External(locator) => {
            let candidate_locator = candidate.target().semantics().locator();
            candidate_locator.path() == locator.path()
                && candidate_locator.declaration() == locator.declaration()
        }
    }
}

#[doc(hidden)]
pub fn merge_dispatch_quality(
    current: DispatchQuality,
    incoming: DispatchQuality,
) -> DispatchQuality {
    use crate::analyzer::semantic::workspace_oracle::dispatch::DispatchQuality::*;
    match (current, incoming) {
        (Cancelled, _) | (_, Cancelled) => Cancelled,
        (Truncated, _) | (_, Truncated) => Truncated,
        (Unsupported(capability), _) => Unsupported(capability),
        (_, Unsupported(capability)) => Unsupported(capability),
        (Unknown, _) | (_, Unknown) => Unknown,
        (Unproven, _) | (_, Unproven) => Unproven,
        (Ambiguous, _) | (_, Ambiguous) => Ambiguous,
        (Complete, Complete) => Complete,
    }
}

#[doc(hidden)]
pub fn low_level_dispatch_work(work: CallRelationWork) -> SemanticWork {
    SemanticWork {
        source_bytes: work.scanned_source_bytes,
        call_sites: usize::from(work.examined_candidates > 0),
        // Resolver rows are transient. Final retained candidates and
        // boundaries are charged exactly once after materialization.
        nested_entries: work.examined_candidates,
        ..SemanticWork::default()
    }
}

#[doc(hidden)]
pub const CANCELLED_TARGET_REASON: &str =
    "resolved target was not materialized because dispatch was cancelled";

#[doc(hidden)]
pub fn semantic_locator_work(locator: &SemanticLocator) -> SemanticWork {
    SemanticWork {
        nested_entries: locator.declaration().segments().len(),
        owned_text_bytes: locator
            .declaration()
            .segments()
            .iter()
            .filter_map(DeclarationSegment::name)
            .map(str::len)
            .fold(locator.path().as_str().len(), usize::saturating_add),
        ..SemanticWork::default()
    }
}

#[doc(hidden)]
pub fn dispatch_boundary_kind_locator_work(kind: &DispatchBoundaryKind) -> SemanticWork {
    match kind {
        DispatchBoundaryKind::External(Some(locator))
        | DispatchBoundaryKind::Unmaterialized(locator)
        | DispatchBoundaryKind::Deferred {
            target: locator, ..
        } => semantic_locator_work(locator),
        DispatchBoundaryKind::External(None)
        | DispatchBoundaryKind::Unresolved
        | DispatchBoundaryKind::HierarchyUnenumerated
        | DispatchBoundaryKind::Truncated => SemanticWork::default(),
    }
}

#[doc(hidden)]
pub fn python_external_model_formals(signature: &Signature) -> Vec<FormalParameterSlot> {
    let call_range = Range {
        start_byte: 0,
        end_byte: 0,
        start_line: 0,
        end_line: 0,
    };
    signature
        .parameters
        .iter()
        .map(|parameter| {
            let passing_mode = match parameter.passing_mode {
                ParameterPassingMode::PositionalOnly => FormalParameterPassingMode::PositionalOnly,
                ParameterPassingMode::PositionalOrNamed => {
                    FormalParameterPassingMode::PositionalOrNamed
                }
                ParameterPassingMode::NamedOnly => FormalParameterPassingMode::NamedOnly,
            };
            FormalParameterSlot {
                names: parameter.name.clone().into_iter().collect(),
                declaration_range: call_range,
                receiver: false,
                variadic: parameter.variadic_kind(),
                passing_mode,
                default_range: parameter.optional.then_some(call_range),
            }
        })
        .collect()
}

#[doc(hidden)]
pub fn zero_source_anchor() -> SourceAnchor {
    let position = SourcePosition::new(0, 0, 0);
    let span = SourceSpan::new(position, position).expect("zero-width sentinel span is ordered");
    SourceAnchor::new(span, 0)
}

#[doc(hidden)]
pub fn proof_from_usage(proof: UsageProof) -> ProofStatus {
    match proof {
        UsageProof::Proven => ProofStatus::Proven,
        UsageProof::Unproven => ProofStatus::Unproven("dispatch target is ambiguous".into()),
    }
}

#[doc(hidden)]
pub fn completeness_from_usage(proof: UsageProof) -> EvidenceCompleteness {
    match proof {
        UsageProof::Proven => EvidenceCompleteness::Complete,
        UsageProof::Unproven => EvidenceCompleteness::Partial(
            "dispatch cannot prove one complete target identity".into(),
        ),
    }
}

#[doc(hidden)]
pub fn scoped_call_dispatch_gap<'a>(
    procedure: &'a ProcedureSemantics,
    call: &SemanticCallSite,
) -> Option<&'a SemanticGap> {
    scoped_dispatch_gap(procedure.gaps(), |gap| {
        gap.point == call.point
            && match gap.subject {
                SemanticGapSubject::Point => true,
                SemanticGapSubject::CallSite(call_site) => call_site == call.id,
                _ => false,
            }
    })
}

#[doc(hidden)]
pub fn scoped_procedure_dispatch_gap(procedure: &ProcedureHandle) -> Option<&SemanticGap> {
    scoped_dispatch_gap(procedure.semantics().gaps(), |gap| {
        gap.subject == SemanticGapSubject::Procedure
    })
}

fn scoped_dispatch_gap(
    gaps: &[SemanticGap],
    matches_scope: impl Fn(&SemanticGap) -> bool,
) -> Option<&SemanticGap> {
    gaps.iter()
        .filter(|gap| {
            gap.impacts.contains(SemanticGapImpact::DispatchCoverage) && matches_scope(gap)
        })
        .max_by_key(|gap| dynamic_dispatch_gap_rank(gap.kind))
}

fn dynamic_dispatch_gap_rank(kind: SemanticGapKind) -> u8 {
    match kind {
        SemanticGapKind::Unproven => 0,
        SemanticGapKind::Ambiguous => 1,
        SemanticGapKind::Unknown => 2,
        SemanticGapKind::Unsupported => 3,
        SemanticGapKind::ExceededBudget => 4,
    }
}

#[doc(hidden)]
pub fn dispatch_gap_quality(gap: &SemanticGap) -> DispatchQuality {
    match gap.kind {
        SemanticGapKind::Ambiguous => DispatchQuality::Ambiguous,
        SemanticGapKind::Unsupported => DispatchQuality::Unsupported(gap.capability),
        SemanticGapKind::ExceededBudget => DispatchQuality::Truncated,
        SemanticGapKind::Unknown | SemanticGapKind::Unproven => DispatchQuality::Unproven,
    }
}

#[doc(hidden)]
pub fn retain_dispatch_candidate(
    candidates: &mut Vec<DispatchCandidate>,
    indexes: &mut HashMap<ProcedureHandle, usize>,
    candidate: DispatchCandidate,
    max_candidates: usize,
) -> bool {
    if let Some(existing) = indexes
        .get(&candidate.target)
        .and_then(|index| candidates.get_mut(*index))
    {
        if matches!(candidate.proof, ProofStatus::Proven) {
            existing.proof = ProofStatus::Proven;
        }
        if matches!(candidate.completeness, EvidenceCompleteness::Complete) {
            existing.completeness = EvidenceCompleteness::Complete;
            existing.partial_cause = None;
        } else if matches!(existing.completeness, EvidenceCompleteness::Partial(_))
            && (existing.partial_cause != candidate.partial_cause
                || existing.partial_cause != Some(crate::analyzer::semantic::oracle::dispatch::DispatchCandidatePartialCause::ImplementorIdentity))
        {
            existing.partial_cause = Some(crate::analyzer::semantic::oracle::dispatch::DispatchCandidatePartialCause::Unattributed);
        }
        return false;
    }
    if candidates.len() >= max_candidates {
        return true;
    }
    indexes.insert(candidate.target.clone(), candidates.len());
    candidates.push(candidate);
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcedureRangeLookupStatus {
    Complete,
    BudgetExhausted,
    Cancelled,
    SourceChanged,
}

pub struct ProcedureRangeLookup {
    pub handles: Vec<ProcedureHandle>,
    pub examined: usize,
    pub status: ProcedureRangeLookupStatus,
}

#[doc(hidden)]
pub struct ProcedureLookupProgress<'a> {
    max_examined: usize,
    cancellation: &'a CancellationToken,
    #[doc(hidden)]
    pub examined: usize,
}

impl<'a> ProcedureLookupProgress<'a> {
    #[doc(hidden)]
    pub const fn new(max_examined: usize, cancellation: &'a CancellationToken) -> Self {
        Self {
            max_examined,
            cancellation,
            examined: 0,
        }
    }

    #[doc(hidden)]
    pub fn examine(&mut self) -> Result<(), ProcedureRangeLookupStatus> {
        self.examine_many(1)
    }

    /// Charge `count` examination steps at once.
    ///
    /// A caller that knows the cost of the whole unit it is about to inspect
    /// charges it here instead of looping over [`Self::examine`], so the
    /// budget sees one decision per unit.
    fn examine_many(&mut self, count: usize) -> Result<(), ProcedureRangeLookupStatus> {
        if self.cancellation.is_cancelled() {
            return Err(ProcedureRangeLookupStatus::Cancelled);
        }
        let examined = self.examined.saturating_add(count);
        if examined > self.max_examined {
            return Err(ProcedureRangeLookupStatus::BudgetExhausted);
        }
        self.examined = examined;
        Ok(())
    }

    #[doc(hidden)]
    pub const fn remaining(&self) -> usize {
        self.max_examined.saturating_sub(self.examined)
    }

    fn partition_point<T>(
        &mut self,
        values: &[T],
        predicate: impl Fn(&T) -> bool,
    ) -> Result<usize, ProcedureRangeLookupStatus> {
        let mut left = 0;
        let mut right = values.len();
        while left < right {
            self.examine()?;
            let middle = left + (right - left) / 2;
            if predicate(&values[middle]) {
                left = middle + 1;
            } else {
                right = middle;
            }
        }
        Ok(left)
    }

    #[doc(hidden)]
    pub fn failed(&self, status: ProcedureRangeLookupStatus) -> ProcedureRangeLookup {
        ProcedureRangeLookup {
            handles: Vec::new(),
            examined: self.examined,
            status,
        }
    }
}

#[doc(hidden)]
pub fn content_identity_with_progress(
    source: &str,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<ContentIdentity, ProcedureRangeLookupStatus> {
    const HASH_CHUNK_BYTES: usize = 64 * 1024;

    let mut digest = Sha256::new();
    if source.is_empty() {
        progress.examine()?;
    } else {
        for chunk in source.as_bytes().chunks(HASH_CHUNK_BYTES) {
            progress.examine()?;
            digest.update(chunk);
        }
    }
    let bytes: [u8; 32] = digest.finalize().into();
    Ok(ContentIdentity::from_digest(StableDigest::from_array(
        bytes,
    )))
}

#[doc(hidden)]
pub fn sort_procedures_by_locator<'a>(
    source: Vec<&'a ProcedureSemantics>,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<Vec<&'a ProcedureSemantics>, ProcedureRangeLookupStatus> {
    sort_with_lookup_progress(source, progress, |left, right| {
        left.locator().cmp(right.locator())
    })
}

fn sort_with_lookup_progress<T: Copy>(
    mut source: Vec<T>,
    progress: &mut ProcedureLookupProgress<'_>,
    compare: impl Fn(&T, &T) -> Ordering,
) -> Result<Vec<T>, ProcedureRangeLookupStatus> {
    let len = source.len();
    let mut width = 1usize;
    let mut target = Vec::with_capacity(len);
    while width < len {
        target.clear();
        let run_width = width.saturating_mul(2);
        for start in (0..len).step_by(run_width) {
            let middle = start.saturating_add(width).min(len);
            let end = start.saturating_add(run_width).min(len);
            let mut left = start;
            let mut right = middle;
            while left < middle && right < end {
                progress.examine()?;
                if compare(&source[left], &source[right]) != Ordering::Greater {
                    target.push(source[left]);
                    left += 1;
                } else {
                    target.push(source[right]);
                    right += 1;
                }
            }
            while left < middle {
                progress.examine()?;
                target.push(source[left]);
                left += 1;
            }
            while right < end {
                progress.examine()?;
                target.push(source[right]);
                right += 1;
            }
        }
        std::mem::swap(&mut source, &mut target);
        width = run_width;
    }
    Ok(source)
}

#[doc(hidden)]
pub fn procedure_source_extent(procedure: &ProcedureSemantics) -> (usize, usize) {
    let span = procedure
        .source_mappings()
        .iter()
        .find(|mapping| {
            mapping.kind == SourceMappingKind::Exact
                && mapping.locator.role() == SemanticRole::SourceMapping
        })
        .map(|mapping| mapping.locator.anchor().span())
        .unwrap_or_else(|| procedure.locator().anchor().span());
    (span.start_byte() as usize, span.end_byte() as usize)
}

fn procedure_owns_source_range(
    procedure: &ProcedureSemantics,
    extent: (usize, usize),
    range: &Range,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<bool, ProcedureRangeLookupStatus> {
    if range.start_byte < extent.0 || extent.1 < range.end_byte {
        return Ok(false);
    }
    for hole in procedure.source_range_holes() {
        progress.examine()?;
        // An enclosing expression may contain a nested body's span. Only
        // inputs inside the unlowered body are excluded from this owner.
        if hole.start_byte() as usize <= range.start_byte
            && range.end_byte <= hole.end_byte() as usize
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn procedure_range_handles(
    artifact: &Arc<SemanticArtifact>,
    exact: Vec<&ProcedureSemantics>,
    enclosing: Vec<&ProcedureSemantics>,
    progress: &mut ProcedureLookupProgress<'_>,
) -> Result<Vec<ProcedureHandle>, ProcedureRangeLookupStatus> {
    let matches = if exact.is_empty() { enclosing } else { exact };
    let mut matches = sort_procedures_by_locator(matches, progress)?;
    matches.dedup_by_key(|procedure| procedure.id());
    let mut handles = Vec::with_capacity(matches.len());
    for procedure in matches {
        progress.examine()?;
        handles.push(
            artifact
                .procedure_handle(procedure.id())
                .expect("validated artifact procedure has a scoped handle"),
        );
    }
    Ok(handles)
}

/// Request-local span lookup storage shared by source extents and exact
/// declaration anchors. The payload retains its caller's artifact ownership.
pub struct ProcedureSpanIndex<T> {
    extents: Vec<(usize, usize, T)>,
    max_ends: Vec<usize>,
}

impl<T: Copy> ProcedureSpanIndex<T> {
    pub fn new(
        extents: Vec<(usize, usize, T)>,
        progress: &mut ProcedureLookupProgress<'_>,
        compare: impl Fn(&T, &T) -> Ordering,
    ) -> Result<Self, ProcedureRangeLookupStatus> {
        let extents = sort_with_lookup_progress(extents, progress, |left, right| {
            (left.0, left.1)
                .cmp(&(right.0, right.1))
                .then_with(|| compare(&left.2, &right.2))
        })?;
        let mut max_ends = vec![0; 2 * extents.len()];
        for (index, (_, end, _)) in extents.iter().enumerate() {
            progress.examine()?;
            max_ends[extents.len() + index] = *end;
        }
        for index in (1..extents.len()).rev() {
            progress.examine()?;
            max_ends[index] = max_ends[2 * index].max(max_ends[2 * index + 1]);
        }
        Ok(Self { extents, max_ends })
    }

    pub fn visit_containing(
        &self,
        range: &Range,
        progress: &mut ProcedureLookupProgress<'_>,
        visit: impl FnMut(
            usize,
            usize,
            &T,
            &mut ProcedureLookupProgress<'_>,
        ) -> Result<(), ProcedureRangeLookupStatus>,
    ) -> Result<(), ProcedureRangeLookupStatus> {
        self.visit_bounds(range.start_byte, range.end_byte, progress, visit)
    }

    /// Include boundary-aligned spans as well as either direction of
    /// containment. Definition lookup still decides the matching category.
    pub fn visit_overlapping(
        &self,
        range: &Range,
        progress: &mut ProcedureLookupProgress<'_>,
        visit: impl FnMut(
            usize,
            usize,
            &T,
            &mut ProcedureLookupProgress<'_>,
        ) -> Result<(), ProcedureRangeLookupStatus>,
    ) -> Result<(), ProcedureRangeLookupStatus> {
        self.visit_bounds(range.end_byte, range.start_byte, progress, visit)
    }

    fn visit_bounds(
        &self,
        max_start: usize,
        min_end: usize,
        progress: &mut ProcedureLookupProgress<'_>,
        mut visit: impl FnMut(
            usize,
            usize,
            &T,
            &mut ProcedureLookupProgress<'_>,
        ) -> Result<(), ProcedureRangeLookupStatus>,
    ) -> Result<(), ProcedureRangeLookupStatus> {
        progress.examine()?;
        let candidates =
            progress.partition_point(&self.extents, |&(start, _, _)| start <= max_start)?;
        let mut pending = Vec::with_capacity(2 * usize::BITS as usize);
        let mut left = self.extents.len();
        let mut right = left + candidates;
        while left < right {
            progress.examine()?;
            if left % 2 == 1 {
                pending.push(left);
                left += 1;
            }
            if right % 2 == 1 {
                right -= 1;
                pending.push(right);
            }
            left /= 2;
            right /= 2;
        }
        while let Some(node) = pending.pop() {
            progress.examine()?;
            if self.max_ends[node] < min_end {
                continue;
            }
            if node < self.extents.len() {
                assert!(pending.len() + 2 <= pending.capacity());
                pending.extend([2 * node, 2 * node + 1]);
                continue;
            }
            let (start, end, value) = &self.extents[node - self.extents.len()];
            visit(*start, *end, value, progress)?;
        }
        Ok(())
    }
}

/// A transient index of procedure source extents for one artifact window.
/// A range-maximum tree skips disjoint owners even when a file-wide
/// initializer overlaps many sibling procedures.
pub struct ProcedureSourceRangeIndex<'a> {
    artifact: &'a Arc<SemanticArtifact>,
    spans: ProcedureSpanIndex<&'a ProcedureSemantics>,
}

impl<'a> ProcedureSourceRangeIndex<'a> {
    /// Conservative live storage through construction, lookup and ranking.
    /// Lookup holds candidate/sort buffers beside the completed index, then
    /// ranking can clone the returned handles to remove enclosing ancestors.
    pub fn reservation_bytes(
        procedures: usize,
    ) -> Result<usize, crate::analyzer::semantic::SemanticArtifactLeaseError> {
        use std::mem::size_of;
        let extent = size_of::<(usize, usize, &ProcedureSemantics)>();
        let construction = 2 * extent;
        let lookup = extent
            + 2 * size_of::<usize>()
            + 3 * size_of::<&ProcedureSemantics>()
            + 2 * size_of::<ProcedureHandle>();
        procedures
            .checked_mul(construction.max(lookup))
            .and_then(|bytes| bytes.checked_add(size_of::<Self>()))
            // Six vector headers plus the bounded traversal stack.
            .and_then(|bytes| {
                bytes.checked_add((18 + 2 * usize::BITS as usize) * size_of::<usize>())
            })
            .ok_or(crate::analyzer::semantic::SemanticArtifactLeaseError::RetainedBytesOverflow)
    }

    /// Live index metadata, excluding artifact storage owned by its lease.
    pub fn retained_bytes(&self) -> usize {
        use std::mem::size_of;
        size_of::<Self>()
            + 4 * size_of::<usize>()
            + self.spans.extents.capacity() * size_of::<(usize, usize, &ProcedureSemantics)>()
            + self.spans.max_ends.capacity() * size_of::<usize>()
    }

    pub fn new(
        artifact: &'a Arc<SemanticArtifact>,
        progress: &mut ProcedureLookupProgress<'_>,
    ) -> Result<Self, ProcedureRangeLookupStatus> {
        let mut extents = Vec::with_capacity(artifact.procedures().len());
        for procedure in artifact.procedures() {
            progress.examine()?;
            let (start, end) = procedure_source_extent(procedure);
            extents.push((start, end, procedure));
        }
        let spans = ProcedureSpanIndex::new(extents, progress, |left, right| {
            left.locator().cmp(right.locator())
        })?;
        Ok(Self { artifact, spans })
    }

    /// Look up one range at a time so scratch storage is bounded by the
    /// procedure census, independent of the number of field usages.
    pub fn lookup(
        &self,
        range: &Range,
        progress: &mut ProcedureLookupProgress<'_>,
    ) -> Result<Vec<ProcedureHandle>, ProcedureRangeLookupStatus> {
        let mut exact = Vec::new();
        let mut enclosing = Vec::new();
        self.spans
            .visit_containing(range, progress, |start, end, &procedure, progress| {
                if !procedure_owns_source_range(procedure, (start, end), range, progress)? {
                    return Ok(());
                }
                let matches = if start == range.start_byte && end == range.end_byte {
                    &mut exact
                } else {
                    &mut enclosing
                };
                if matches.capacity() == 0 {
                    matches.reserve_exact(self.spans.extents.len());
                }
                matches.push(procedure);
                Ok(())
            })?;
        procedure_range_handles(self.artifact, exact, enclosing, progress)
    }
}

pub fn procedures_for_source_ranges(
    artifact: &Arc<SemanticArtifact>,
    ranges: &[Range],
    max_examined: usize,
    cancellation: &CancellationToken,
) -> ProcedureRangeLookup {
    let mut progress = ProcedureLookupProgress::new(max_examined, cancellation);
    // A one-off lookup scans once; sorting an index here would add repeated
    // O(procedures log procedures) work for independent source-site callers.
    // Consumers with many ranges can build ProcedureSourceRangeIndex once.
    let lookup = (|| {
        let mut exact = Vec::new();
        let mut enclosing = Vec::new();
        for procedure in artifact.procedures() {
            progress.examine()?;
            let extent = procedure_source_extent(procedure);
            let mut exact_match = false;
            let mut enclosing_match = false;
            for range in ranges {
                progress.examine()?;
                if !procedure_owns_source_range(procedure, extent, range, &mut progress)? {
                    continue;
                }
                if extent == (range.start_byte, range.end_byte) {
                    exact_match = true;
                    break;
                }
                enclosing_match = true;
            }
            if exact_match {
                exact.push(procedure);
            } else if enclosing_match {
                enclosing.push(procedure);
            }
        }
        procedure_range_handles(artifact, exact, enclosing, &mut progress)
    })();
    let handles = match lookup {
        Ok(handles) => handles,
        Err(status) => return progress.failed(status),
    };
    ProcedureRangeLookup {
        handles,
        examined: progress.examined,
        status: ProcedureRangeLookupStatus::Complete,
    }
}

/// Every procedure in one file artifact, charged against the shared traversal
/// budget.
///
/// Policy call binding uses this instead of narrowing by procedure-anchor
/// containment. Narrowing loses calls in languages whose procedure anchors
/// cover only the declaration header: Ruby anchors `def name`, not the body,
/// so no procedure ever contains a body span (#1953 for taint, #1957 for
/// typestate). The call site's own source anchor, which the caller compares
/// when it selects a call, is the identity that decides the binding.
///
/// Each procedure costs `1 + call_sites().len()` because the caller inspects
/// every call site of every returned procedure.
pub fn procedures_in_artifact(
    artifact: &Arc<SemanticArtifact>,
    max_examined: usize,
    cancellation: &CancellationToken,
) -> ProcedureRangeLookup {
    let mut progress = ProcedureLookupProgress::new(max_examined, cancellation);
    let mut handles = Vec::with_capacity(artifact.procedures().len());
    for procedure in artifact.procedures() {
        if let Err(status) = progress.examine_many(1 + procedure.call_sites().len()) {
            return progress.failed(status);
        }
        handles.push(
            artifact
                .procedure_handle(procedure.id())
                .expect("validated artifact procedure has a scoped handle"),
        );
    }
    ProcedureRangeLookup {
        handles,
        examined: progress.examined,
        status: ProcedureRangeLookupStatus::Complete,
    }
}

#[doc(hidden)]
pub fn procedure_matches_definition(procedure: &ProcedureSemantics, definition: &CodeUnit) -> bool {
    if definition.is_class() {
        return procedure.kind() == ProcedureKind::Constructor;
    }
    if !definition.is_callable() {
        return false;
    }
    let Some(name) = procedure
        .locator()
        .declaration()
        .segments()
        .last()
        .and_then(DeclarationSegment::name)
    else {
        return definition.is_anonymous();
    };
    name == definition.identifier()
        || (procedure.kind() == ProcedureKind::Constructor && name == definition.short_name())
        // A JS/TS static member's declaration identity carries a `$static`
        // suffix (`read$static`); its semantic procedure is the class method
        // `read` with `is_static`. Both spellings assert the same fact, so
        // accept the stripped name exactly when the procedure declares static
        // (#2717).
        || (procedure.properties().is_static
            && definition
                .identifier()
                .strip_suffix("$static")
                .is_some_and(|stripped| name == stripped))
}

#[doc(hidden)]
pub fn agreed_external_formal_contract(
    metadata: impl IntoIterator<Item = brokk_bifrost_core::analyzer::model::SignatureMetadata>,
) -> Option<ExactExternalFormalContract> {
    let mut agreed = None;
    for candidate in metadata {
        let candidate = ExactExternalFormalContract::from_metadata(&candidate)?;
        match &agreed {
            None => agreed = Some(candidate),
            Some(existing) if existing == &candidate => {}
            Some(_) => return None,
        }
    }
    agreed
}

#[doc(hidden)]
pub fn source_anchor_for_range(
    source: &str,
    range: &Range,
) -> Result<SourceAnchor, SemanticProviderError> {
    let start = source_position(source, range.start_byte)?;
    let end = source_position(source, range.end_byte)?;
    let span = SourceSpan::new(start, end)
        .map_err(|error| SemanticProviderError::invalid_identity(error.to_string()))?;
    Ok(SourceAnchor::new(span, 0))
}

fn source_position(source: &str, offset: usize) -> Result<SourcePosition, SemanticProviderError> {
    if offset > source.len() || !source.is_char_boundary(offset) {
        return Err(SemanticProviderError::invalid_identity(
            "resolved declaration range is outside its UTF-8 source",
        ));
    }
    let bytes = source.as_bytes();
    let line_start = bytes[..offset]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline.saturating_add(1));
    let line = bytes[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count();
    Ok(SourcePosition::new(
        u32::try_from(offset)
            .map_err(|_| SemanticProviderError::invalid_identity("source offset exceeds u32"))?,
        u32::try_from(line)
            .map_err(|_| SemanticProviderError::invalid_identity("source line exceeds u32"))?,
        u32::try_from(offset.saturating_sub(line_start))
            .map_err(|_| SemanticProviderError::invalid_identity("source column exceeds u32"))?,
    ))
}

#[doc(hidden)]
pub const fn dispatch_boundary_rank(kind: &DispatchBoundaryKind) -> u8 {
    match kind {
        DispatchBoundaryKind::External(_) => 0,
        DispatchBoundaryKind::Unmaterialized(_) => 1,
        DispatchBoundaryKind::Deferred { .. } => 2,
        DispatchBoundaryKind::Unresolved => 3,
        DispatchBoundaryKind::Truncated => 4,
        DispatchBoundaryKind::HierarchyUnenumerated => 5,
    }
}

#[doc(hidden)]
pub fn compare_optional_locators(
    left: Option<&SemanticLocator>,
    right: Option<&SemanticLocator>,
) -> Ordering {
    match (left, right) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(left), Some(right)) => compare_locator_fields(left, right),
    }
}

#[doc(hidden)]
pub fn compare_locator_fields(left: &SemanticLocator, right: &SemanticLocator) -> Ordering {
    let left_anchor = left.anchor();
    let right_anchor = right.anchor();
    let left_span = left_anchor.span();
    let right_span = right_anchor.span();
    left.path()
        .cmp(right.path())
        .then_with(|| left_span.start_byte().cmp(&right_span.start_byte()))
        .then_with(|| left_span.end_byte().cmp(&right_span.end_byte()))
        .then_with(|| left_anchor.occurrence().cmp(&right_anchor.occurrence()))
        // Source anchors ordinarily distinguish dispatch targets. Retain the
        // locator's complete stable identity as a deterministic tie-breaker.
        .then_with(|| left.cmp(right))
}

#[cfg(test)]
mod range_sort_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::cell::Cell;

    #[test]
    #[hardwon("#14365: procedure prefix comparisons escaped work allowance and cancellation")]
    fn procedure_prefix_search_stops_at_budget_and_cancellation() {
        let cancellation = CancellationToken::new();
        let comparisons = Cell::new(0);
        let mut bounded = ProcedureLookupProgress::new(1, &cancellation);
        assert_eq!(
            bounded.partition_point(&[1, 2, 3, 4], |_| {
                comparisons.set(comparisons.get() + 1);
                true
            }),
            Err(ProcedureRangeLookupStatus::BudgetExhausted)
        );
        assert_eq!(bounded.examined, 1);
        assert_eq!(comparisons.get(), 1);

        comparisons.set(0);
        let mut interrupted = ProcedureLookupProgress::new(usize::MAX, &cancellation);
        assert_eq!(
            interrupted.partition_point(&[1, 2, 3, 4], |_| {
                comparisons.set(comparisons.get() + 1);
                cancellation.cancel();
                true
            }),
            Err(ProcedureRangeLookupStatus::Cancelled)
        );
        assert_eq!(interrupted.examined, 1);
        assert_eq!(comparisons.get(), 1);
    }

    #[test]
    #[hardwon("#14365: procedure extent sorting ignored work allowance and cancellation")]
    fn procedure_range_sort_stops_at_budget_and_cancellation() {
        let cancellation = CancellationToken::new();
        let mut bounded = ProcedureLookupProgress::new(2, &cancellation);
        assert_eq!(
            sort_with_lookup_progress(vec![4, 3, 2, 1], &mut bounded, i32::cmp),
            Err(ProcedureRangeLookupStatus::BudgetExhausted),
        );
        assert_eq!(bounded.examined, 2);

        let mut interrupted = ProcedureLookupProgress::new(usize::MAX, &cancellation);
        let comparisons = Cell::new(0);
        assert_eq!(
            sort_with_lookup_progress(vec![4, 3, 2, 1], &mut interrupted, |left, right| {
                comparisons.set(comparisons.get() + 1);
                cancellation.cancel();
                left.cmp(right)
            }),
            Err(ProcedureRangeLookupStatus::Cancelled),
        );
        assert_eq!(comparisons.get(), 1);
        assert_eq!(interrupted.examined, 1);
    }
}

#[cfg(test)]
mod procedure_span_index_tests {
    use super::*;

    #[test]
    fn span_queries_preserve_linear_boundaries_ties_and_cancellation() {
        let cancellation = CancellationToken::default();
        for spans in [
            vec![],
            vec![
                (0, 0, 0),
                (0, 10, 1),
                (2, 4, 2),
                (2, 4, 3),
                (4, 10, 4),
                (10, 10, 5),
            ],
        ] {
            let mut construction = ProcedureLookupProgress::new(usize::MAX, &cancellation);
            let index =
                ProcedureSpanIndex::new(spans.clone(), &mut construction, usize::cmp).unwrap();
            for (start, end) in [
                (0, 0),
                (0, 10),
                (2, 4),
                (4, 4),
                (10, 10),
                (10, 11),
                (11, 12),
            ] {
                let range = Range {
                    start_byte: start,
                    end_byte: end,
                    start_line: 0,
                    end_line: 0,
                };
                let mut containing = Vec::new();
                let mut overlapping = Vec::new();
                let mut progress = ProcedureLookupProgress::new(usize::MAX, &cancellation);
                index
                    .visit_containing(&range, &mut progress, |_, _, &value, _| {
                        containing.push(value);
                        Ok(())
                    })
                    .unwrap();
                index
                    .visit_overlapping(&range, &mut progress, |_, _, &value, _| {
                        overlapping.push(value);
                        Ok(())
                    })
                    .unwrap();
                containing.sort();
                overlapping.sort();
                let expected = |predicate: fn(usize, usize, usize, usize) -> bool| {
                    let mut values = spans
                        .iter()
                        .filter(|&&(lo, hi, _)| predicate(lo, hi, start, end))
                        .map(|&(_, _, value)| value)
                        .collect::<Vec<_>>();
                    values.sort();
                    values
                };
                assert_eq!(
                    containing,
                    expected(|lo, hi, start, end| lo <= start && end <= hi)
                );
                assert_eq!(
                    overlapping,
                    expected(|lo, hi, start, end| lo <= end && start <= hi)
                );
                let mut stopped = ProcedureLookupProgress::new(0, &cancellation);
                assert_eq!(
                    index.visit_containing(&range, &mut stopped, |_, _, _, _| panic!(
                        "refused lookup cannot visit"
                    )),
                    Err(ProcedureRangeLookupStatus::BudgetExhausted)
                );
                let cancelled = CancellationToken::default();
                cancelled.cancel();
                let mut stopped = ProcedureLookupProgress::new(usize::MAX, &cancelled);
                assert_eq!(
                    index.visit_overlapping(&range, &mut stopped, |_, _, _, _| panic!(
                        "cancelled lookup cannot visit"
                    )),
                    Err(ProcedureRangeLookupStatus::Cancelled)
                );
            }
        }
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        let mut progress = ProcedureLookupProgress::new(usize::MAX, &cancelled);
        assert!(matches!(
            ProcedureSpanIndex::new(vec![(0, 1, 0usize)], &mut progress, usize::cmp),
            Err(ProcedureRangeLookupStatus::Cancelled)
        ));
    }
}
