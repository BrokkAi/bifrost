//! Pipeline execution for the `call_bindings` step (issues #2438 and #2499).
//!
//! The step takes a `call_shape` row -- the facts-arena side of a call, which
//! already owns the stable site, group and argument identities -- and pairs it
//! with the callee the production definition resolver names for the same site.
//! [`crate::analyzer::usages::call_binding::call_binding_report`] then applies
//! the shared formal-slot matcher and returns one row per actual.
//!
//! Nothing here decides an overload. Resolving the callee reference runs the
//! same definition resolver every other exact-call consumer runs, and that
//! resolver is the consumer of
//! [`crate::analyzer::usages::applicability::ApplicabilityOutcome::winners`],
//! so the target a binding row names is the target the workspace binds. This
//! module never measures applicability to choose between candidates. A native
//! rejected family can supply a shape-only diagnostic layout, without an
//! executable identity or selector proof.
//!
//! Every call shape produces at least one row. An unreadable shape, an
//! unresolved or ambiguous callee, a callable whose formals nobody recorded,
//! and a receiver whose own resolution failed in a language that writes the
//! receiver into the declared parameter list each produce the mandatory
//! terminal row with the typed reason, so zero rows can never be read as "this
//! call binds no argument".
//!
//! This module owns the workspace-side evidence the row producer must not
//! re-derive: which callable owns the formals (a Python class callee's are
//! `__init__`'s), what fills the receiver position, and which published
//! signature entry the call selects.

use super::dispatch::{DispatchBoundaryClass, DispatchCompleteness, DispatchProof, DispatchStatus};
use super::*;
use crate::analyzer::store::resolution_operation::native_units::{
    NativeInvocationOutcome, ProjectedNativeModelMemberSelection,
};
use brokk_bifrost_rql_api::structural::results::GapCapture;

use crate::analyzer::languages::SourceCallableApplication;
use crate::analyzer::lexical_definitions::{
    FormalParameterLayout, FormalParameterPassingMode, FormalParameterSlot, FormalVariadicKind,
    receiver_is_declared_parameter,
};
use crate::analyzer::resolution::ResolutionCompletion;
use crate::analyzer::semantic::UnmaterializedExternalTarget;
use crate::analyzer::semantic::{ClassIdentity, LengthDelimitedDigest, MemberDeclaration};
use crate::analyzer::semantic_model::selected_model_callable;
use crate::analyzer::semantic_model::{
    Completeness, ParameterPassingMode, ProcedureSummaryMemberKey, SemanticModelCallApplication,
    SemanticModelCallableDisposition, SemanticModelCallableIncompleteReason,
    SemanticModelCallableKey, SemanticModelCompleteness, SemanticModelMatchDisposition,
    SemanticModelOriginKind, SemanticModelProof, SemanticModelProvenance,
};
use crate::analyzer::usages::call_binding::{
    CallBindingCoverage, CallBindingMapping, CallBindingReport, CallBindingRow, CallBindingTarget,
    CallReceiverBinding, call_binding_report,
};
use crate::analyzer::usages::call_conversion::ConversionUnknown;
use crate::analyzer::usages::call_relations::{
    SourceCallableResult, formal_owner_for_callee, python_first_formal_is_bound,
};
use crate::analyzer::usages::callable_signature::{
    SelectedSignature, callable_signature_reports, signature_choice,
};
use crate::analyzer::usages::effects::ModeledProcedureKey;
use crate::analyzer::usages::get_definition::{
    CallTargetLookupOutcome, DefinitionLookupDiagnostic, DefinitionLookupStatus,
    DefinitionResolutionAuthority,
};
use brokk_bifrost_core::analyzer::structural::callable::{
    ArgumentListKind, CallKind, CallShapeCoverage, ReceiverContract,
};

use super::dispatch::DispatchSiteAnswer;

const BINDING_BASE: &str = "call_bindings did not establish complete actual-to-formal coverage (dispatch outcome={}, coverage={}, target_count={}, binding coverage={})";
const SELECTOR_BASE: &str = "call_bindings established an exact declared target and actual-to-formal mapping, but exact selector proof remains unavailable (dispatch outcome={}, coverage={}, target_count={})";
const MAX_TARGET_COUNT_DIGITS: usize = usize::MAX.ilog10() as usize + 1;
const BINDING_BASE_MAX: usize = BINDING_BASE.len() - 8
    + "exceeded_budget".len()
    + "exhaustive".len()
    + MAX_TARGET_COUNT_DIGITS
    + "unsupported".len();
const SELECTOR_BASE_MAX: usize = SELECTOR_BASE.len() - 6
    + "exceeded_budget".len()
    + "exhaustive".len()
    + MAX_TARGET_COUNT_DIGITS;
pub(super) const REFUSAL_BASE_RESERVE: usize = if BINDING_BASE_MAX > SELECTOR_BASE_MAX {
    BINDING_BASE_MAX + 1
} else {
    SELECTOR_BASE_MAX + 1
};

struct RefusalReasonItem<'a> {
    label: &'static str,
    value: &'a dyn std::fmt::Debug,
}
impl std::fmt::Debug for RefusalReasonItem<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The old overflow items were Debug-formatted Strings, including
        // quotes and escapes. Allocate only for an item actually rendered.
        let item = format!("{}={:?}", self.label, self.value);
        std::fmt::Debug::fmt(&item, f)
    }
}

#[cfg(test)]
mod refusal_reason_item_tests {
    use super::RefusalReasonItem;

    #[test]
    fn overflow_reason_item_matches_old_string_debug() {
        let value = "quote \" and newline\n";
        for label in ["binding", "dispatch", "receiver"] {
            let item = RefusalReasonItem {
                label,
                value: &value,
            };
            assert_eq!(
                format!("{item:?}"),
                format!("{:?}", format!("{label}={value:?}"))
            );
        }
    }
}

// Preserve fitting diagnostics exactly; on overflow each upstream diagnostic
// remains one whole detail record with an exact omission count.
struct LookupDiagnosticList<'a>(&'a [DefinitionLookupDiagnostic]);
impl std::fmt::Display for LookupDiagnosticList<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (index, diagnostic) in self.0.iter().enumerate() {
            if index != 0 {
                f.write_str("; ")?;
            }
            write!(f, "{}: {}", diagnostic.kind, diagnostic.message)?;
        }
        Ok(())
    }
}
fn incomplete_lookup_diagnostic_message(
    header: &'static str,
    diagnostics: &[DefinitionLookupDiagnostic],
) -> brokk_bifrost_core::bounded_output::BoundedProse {
    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!("{header}{}", LookupDiagnosticList(diagnostics)),
        format_args!("{header}detail_kind=DefinitionLookupDiagnostic"),
        diagnostics
            .iter()
            .map(|diagnostic| (&diagnostic.kind, &diagnostic.message)),
    )
}

/// Query-local proof tying this exact source call and lexical binder to one
/// selected executable procedure. Layout reuse never retains this certificate.
pub(super) struct SourceCallableBindingEvidence {
    binding: crate::analyzer::resolution::lexical_definition::LexicalDefinition,
    call_key: brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey,
    call_context: usize,
    call: crate::analyzer::semantic::CallSiteHandle,
    target_key: brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
    target: super::semantic::SemanticProcedureValue,
    layout: crate::analyzer::usages::call_relations::SourceCallableLayout,
}

impl SourceCallableBindingEvidence {
    pub(super) fn is_direct_go_application(&self) -> bool {
        self.layout.application == SourceCallableApplication::NoReceiver
    }

    pub(super) fn source(&self) -> &str {
        self.target.source_text()
    }
    pub(super) fn binding(
        &self,
    ) -> &crate::analyzer::resolution::lexical_definition::LexicalDefinition {
        &self.binding
    }
    pub(super) fn callable_range(&self) -> crate::analyzer::Range {
        source_callable_range(super::semantic::procedure_callable_span(
            &self.target.handle,
        ))
    }
}

fn source_callable_range(span: crate::analyzer::semantic::SourceSpan) -> crate::analyzer::Range {
    crate::analyzer::Range {
        start_byte: span.start_byte() as usize,
        end_byte: span.end_byte() as usize,
        start_line: span.start().line() as usize + 1,
        end_line: span.end().line() as usize + 1,
    }
}

fn source_callable_evidence(
    analyzer: &dyn IAnalyzer,
    bindings: &mut CallBindingCache,
    semantic: &mut SemanticQueryContext<'_>,
    shape: &CallShapeValue,
    answer: &DispatchSiteAnswer,
    binding: crate::analyzer::resolution::lexical_definition::LexicalDefinition,
) -> Option<SourceCallableBindingEvidence> {
    let file = &shape.report.outcome.file;
    let source_identity = shape.facts.as_ref()?.source_identity();
    if shape
        .seed
        .as_ref()
        .is_some_and(|seed| &seed.file != file || seed.facts.source_identity() != source_identity)
    {
        semantic.push_source_generation_changed(file);
        return None;
    }
    if answer.status != DispatchStatus::Resolved
        || !answer.coverage.is_exhaustive()
        || !answer.unnamed_boundaries.is_empty()
        || answer.call_site_count != 1
    {
        return None;
    }
    let [arm] = answer.arms.as_slice() else {
        return None;
    };
    if arm.proof != DispatchProof::Proven
        || arm.completeness != DispatchCompleteness::Complete
        || arm.boundary.is_some()
        || arm.boundary_kind.is_some()
        || arm.target_unit.is_some()
    {
        return None;
    }
    let (call, _) =
        semantic.exact_call_site_at_source(file, shape.report.outcome.range, source_identity)?;
    let context = answer.call_contexts.get(arm.call_context)?;
    let call_key = (call.procedure().durable_key(), call.id());
    if context.call.as_ref() != Some(&call_key)
        || context.proven_non_callable
        || !context.residuals.is_empty()
        || !context.unnamed_boundaries.is_empty()
    {
        return None;
    }
    let target_key = arm.target_procedure.as_ref()?;
    let locator = arm.target_locator.as_ref()?;
    if &target_key.0 != call.procedure().artifact().key() {
        semantic.push_source_generation_changed(file);
        return None;
    }
    let target = semantic.selected_source_procedure(target_key, locator)?;
    if target.handle.durable_key() != *target_key || target.file() != file {
        return None;
    }
    if !semantic.source_callable_inputs_available(file, &target.handle) {
        return None;
    }
    let callable_range =
        source_callable_range(super::semantic::procedure_callable_span(&target.handle));
    let source = target.source_text();
    let mut step = || semantic.source_callable_scope_step(file);
    if !matches!(
        bindings.source_callable_matches_binding(
            analyzer,
            file,
            source,
            &binding,
            callable_range,
            &mut step,
        ),
        SourceCallableResult::Found(())
    ) {
        return None;
    }
    let SourceCallableResult::Found(layout) = bindings.source_callable_layout(
        analyzer,
        file,
        &target_key.0,
        target_key.1,
        callable_range,
        source,
        &mut step,
    ) else {
        return None;
    };
    Some(SourceCallableBindingEvidence {
        binding,
        call_key,
        call_context: arm.call_context,
        call,
        target_key: target_key.clone(),
        target,
        layout,
    })
}

/// Reacquire the exact resolver selection for a result-obligation reader.
/// Incomplete, truncated and external selections never certify a source arm.
pub(super) fn selected_source_callable_evidence(
    analyzer: &dyn IAnalyzer,
    bindings: &mut CallBindingCache,
    semantic: &mut SemanticQueryContext<'_>,
    shape: &CallShapeValue,
    answer: &DispatchSiteAnswer,
) -> Option<SourceCallableBindingEvidence> {
    let outcome = &shape.report.outcome;
    let lookup = bindings.resolved_call_target(
        analyzer,
        &outcome.file,
        outcome.callee_range?,
        Some(semantic.cancellation()),
    )?;
    if lookup.outcome.status != DefinitionLookupStatus::Resolved
        || !lookup.outcome.definitions.is_empty()
        || lookup.structure_unavailable
        || lookup.unproven_link_unit
        || lookup.truncated
        || lookup.exact_external_call.is_some()
    {
        return None;
    }
    source_callable_evidence(
        analyzer,
        bindings,
        semantic,
        shape,
        answer,
        lookup.outcome.lexical_definition?,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallBindingIdentityRequest {
    None,
    PathIdentityAndProgramPoint,
    ProgramPoint,
}

impl CallBindingIdentityRequest {
    fn needs_program_point(self) -> bool {
        matches!(self, Self::PathIdentityAndProgramPoint | Self::ProgramPoint)
    }
}

/// One derived binding report shared by every row of one call site, beside the
/// rendering of the target the report named.
#[derive(Debug, Clone)]
pub(super) struct CallBindingSiteValue {
    pub(super) workspace_declaration_proven: bool,
    pub(super) possible_runtime_target: bool,
    pub(super) report: Arc<CallBindingReport>,
    /// The exact call-shape report that supplied the actual argument rows.
    pub(super) shape: CallShapeValue,
    /// The target rendered as a workspace declaration, when the workspace
    /// indexes an exact range for it.
    pub(super) target: Option<DeclarationValue>,
    /// Process-independent identity of the workspace declaration selected by
    /// the production resolver. Unlike the rendered declaration `id`, this is
    /// independent of source ranges and is suitable for policy predicates.
    pub(super) declared_target_id: Option<String>,
    /// The `callable_signature` row this binding selects: the target's only
    /// entry, or the entry of a multi-entry set that this call's arity accepts.
    /// Absent when entries with different parameter lists accept it, or none
    /// does, because naming one would be a selection nothing made.
    pub(super) signature_id: Option<String>,
    /// Exact callable-family identity. Complete overload families retain one
    /// identity here without selecting an overload record.
    pub(super) model_callable_id: Option<String>,
    /// Exact formal-layout identity for this call application. This remains
    /// available when compatible overloads share the layout.
    pub(super) formal_layout_id: Option<String>,
    /// The semantic dispatch answer for this exact call range. Its target
    /// identity is the #2438 dispatch identity; source declarations remain a
    /// presentation-only materialized view.
    pub(super) dispatch: CallBindingDispatch,
    /// Exactness of the endpoint selector, kept separate from runtime dispatch.
    /// `resolver_declaration` proves only the selected declaration and formals;
    /// dispatch/body completeness remains independent.
    /// `authored_summary` means the declaration identity is exact and the one
    /// residual override boundary is covered by an explicit reviewed contract.
    pub(super) selector: CallBindingSelectorProof,
    /// The declared semantic target identity. This is separate from the
    /// dispatch identity because a model can identify one external declaration
    /// while runtime dispatch remains open or partial.
    pub(super) semantic_target_id: Option<String>,
    /// Whether the declared target came from an indexed source declaration or
    /// the activated semantic-model overlay.
    pub(super) target_origin: Option<&'static str>,
    pub(super) model_id: Option<String>,
    /// Exact aliases declared by the selected semantic-model member. These
    /// are identity locators, not display-name fallbacks.
    pub(super) model_aliases: Vec<String>,
    pub(super) pack_id: Option<String>,
    pub(super) semantic_model_provenance: Option<Arc<SemanticModelProvenance>>,
    /// Stable identity of the type that owns this callable's receiver, when
    /// the shared binder establishes one. An exact model owner takes
    /// precedence; otherwise this is the source declaration identity. It is
    /// never a qualified/display name.
    pub(super) receiver_type_id: Option<String>,
    /// Resolver-owned semantic identity for a modeled callable. Format
    /// relations use this structured key to select a reviewed library
    /// contract; they never infer a library from the callee display name.
    pub(super) modeled_key: Option<ModeledProcedureKey>,
    /// Exact semantic program point of the modeled call, when the source call
    /// maps uniquely into the semantic artifact.
    pub(super) program_point_id: Option<String>,
    /// Query-local lexical binding identities for actual arguments, aligned
    /// with `report.rows`. A missing identity is structured unknown.
    pub(super) binding_ids: Vec<Option<String>>,
    /// Correlation identity for a path argument: a lexical binding identity
    /// or a direct decoded literal, with disjoint prefixes so the two domains
    /// cannot compare equal accidentally.
    pub(super) path_identities: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
pub(super) struct CallBindingSelectorProof {
    pub(super) exact: bool,
    pub(super) tier: Option<&'static str>,
    pub(super) summary_id: Option<String>,
    pub(super) summary_model_id: Option<String>,
    pub(super) summary_provenance: Option<Arc<SemanticModelProvenance>>,
}

impl CallBindingSelectorProof {
    fn unavailable() -> Self {
        Self {
            exact: false,
            tier: None,
            summary_id: None,
            summary_model_id: None,
            summary_provenance: None,
        }
    }

    fn derived() -> Self {
        Self {
            exact: true,
            tier: Some("derived"),
            summary_id: None,
            summary_model_id: None,
            summary_provenance: None,
        }
    }

    fn declaration() -> Self {
        Self {
            tier: Some("resolver_declaration"),
            ..Self::derived()
        }
    }

    fn authored_summary(
        summary_id: String,
        summary_model_id: String,
        provenance: SemanticModelProvenance,
    ) -> Self {
        Self {
            exact: true,
            tier: Some("authored_summary"),
            summary_id: Some(summary_id),
            summary_model_id: Some(summary_model_id),
            summary_provenance: Some(Arc::new(provenance)),
        }
    }
}

/// The dispatch quality carried alongside every binding row of one call.
///
/// A singular target id is published only when dispatch retained exactly one
/// target arm. The proof, completeness, and candidate coverage remain
/// independently visible, so an open or partial one-arm answer cannot be read
/// as an exact target merely because it has an id.
#[derive(Debug, Clone)]
pub(super) struct CallBindingDispatch {
    pub(super) target_id: Option<String>,
    pub(super) proof: Option<DispatchProof>,
    pub(super) completeness: Option<DispatchCompleteness>,
    /// The typed cause of a partial singular arm, when the oracle named one.
    pub(super) partial_cause: Option<crate::analyzer::semantic::DispatchBoundaryPartialCause>,
    pub(super) status: DispatchStatus,
    pub(super) coverage_status: crate::analyzer::semantic::CandidateCoverage,
    pub(super) target_count: usize,
    pub(super) targets_truncated: bool,
}

impl CallBindingDispatch {
    fn unavailable() -> Self {
        Self {
            target_id: None,
            proof: None,
            completeness: None,
            partial_cause: None,
            status: DispatchStatus::Unknown,
            coverage_status: crate::analyzer::semantic::CandidateCoverage::Open,
            target_count: 0,
            targets_truncated: false,
        }
    }

    fn is_exact(&self) -> bool {
        self.status == DispatchStatus::Resolved
            && self.coverage_status.is_exhaustive()
            && self.proof == Some(DispatchProof::Proven)
            && self
                .completeness
                .is_some_and(|completeness| selects_whole_target(completeness, self.partial_cause))
            && self.target_count > 0
    }

    fn from_answer(
        answer: &DispatchSiteAnswer,
        source_target: Option<&CodeUnit>,
        model_target_id: Option<&str>,
        source_procedure: Option<(
            &brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
            &crate::analyzer::semantic::SemanticLocator,
        )>,
    ) -> Self {
        let compatible = |arm: &&super::dispatch::DispatchArm| {
            (arm.target_unit.as_ref() == source_target && source_target.is_some())
                || (arm.target_unit.is_none()
                    && model_target_id.is_some_and(|id| id == arm.target_id))
                || source_procedure.is_some_and(|(key, locator)| {
                    arm.target_procedure.as_ref() == Some(key)
                        && arm.target_locator.as_ref() == Some(locator)
                })
        };
        // An exact external declaration identifies the selected endpoint even
        // when dispatch retains an unnamed override boundary. Keep that open
        // runtime coverage below, but do not erase the independently exact
        // declaration join. Multiple distinct external ids remain ambiguous.
        let mut exact_external = answer
            .arms
            .iter()
            .filter(|arm| arm.exact_external_target.is_some())
            .filter(compatible)
            .collect::<Vec<_>>();
        exact_external.sort_by(|left, right| left.target_id.cmp(&right.target_id));
        exact_external.dedup_by(|left, right| left.target_id == right.target_id);
        let singular = match exact_external.as_slice() {
            [arm] => Some(*arm),
            [] => (answer.arms.len() == 1 && answer.unnamed_boundaries.is_empty())
                .then(|| &answer.arms[0])
                .filter(compatible),
            _ => None,
        };
        Self {
            target_id: singular.map(|arm| arm.target_id.clone()),
            proof: singular.map(|arm| arm.proof),
            completeness: singular.map(|arm| arm.completeness),
            partial_cause: singular.and_then(|arm| arm.boundary_reason),
            status: answer.status,
            coverage_status: answer.coverage,
            target_count: answer.arms.len(),
            targets_truncated: answer.coverage.is_truncated(),
        }
    }

    fn from_receiver_proof_targets(target_ids: &[String]) -> Self {
        assert!(
            !target_ids.is_empty(),
            "receiver proof has at least one target"
        );
        Self {
            target_id: (target_ids.len() == 1).then(|| target_ids[0].clone()),
            proof: Some(DispatchProof::Proven),
            completeness: Some(DispatchCompleteness::Complete),
            partial_cause: None,
            status: DispatchStatus::Resolved,
            coverage_status: crate::analyzer::semantic::CandidateCoverage::Exhaustive,
            target_count: target_ids.len(),
            targets_truncated: false,
        }
    }

    fn from_resolver_owned_external(target_id: &str) -> Self {
        Self {
            target_id: Some(target_id.to_owned()),
            proof: Some(DispatchProof::Proven),
            completeness: Some(DispatchCompleteness::Complete),
            partial_cause: None,
            status: DispatchStatus::Resolved,
            coverage_status: crate::analyzer::semantic::CandidateCoverage::Exhaustive,
            target_count: 1,
            targets_truncated: false,
        }
    }

    fn keep_open_for_receiver_evidence(&mut self) {
        self.status = DispatchStatus::Unproven;
        self.coverage_status = crate::analyzer::semantic::CandidateCoverage::Open;
        if self.target_id.is_some() {
            self.proof = Some(DispatchProof::Unproven);
            self.completeness = Some(DispatchCompleteness::Partial);
        }
        self.partial_cause = None;
    }
}

/// Whether an arm's completeness covers the selection of its target.
///
/// A selector asks which callee a call binds to, not what the callee does. An
/// external arm whose only gap is its unavailable body still names one whole
/// target: the oracle proved that identity, and the missing transfers are a
/// call-modeling question that summaries and `:call-modeling` answer. Any
/// other partial arm, or one without a typed cause, leaves selection open.
fn selects_whole_target(
    completeness: DispatchCompleteness,
    partial_cause: Option<crate::analyzer::semantic::DispatchBoundaryPartialCause>,
) -> bool {
    match (completeness, partial_cause) {
        (DispatchCompleteness::Complete, _) => true,
        (
            DispatchCompleteness::Partial,
            Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::ExternalBodyUnavailable),
        ) => true,
        (
            DispatchCompleteness::Partial,
            Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::ConsultedImportGap)
            | Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::FieldCallableTargetsNotEnumerated)
            | Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::ReceiverPrefixBound)
            | Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::Execution(_))
            | Some(crate::analyzer::semantic::DispatchBoundaryPartialCause::ExecutionWithConsultedImportGap(_))
            | None,
        ) => false,
    }
}

/// Whether an exact receiver proof can close this dispatch answer at all. This
/// reads only the answer, so a caller can skip a proof that could not be used.
fn dispatch_accepts_receiver_proof(answer: &DispatchSiteAnswer) -> bool {
    let named_targets = !answer.arms.is_empty()
        && answer
            .arms
            .iter()
            // #18194 demotes the statically bound body of an open member
            // call to Unproven before this exact-receiver proof runs. That
            // demotion is the same possible-override residual an exact
            // constructor receiver is allowed to close here; any other
            // Unproven arm still keeps the dispatch open.
            .all(|arm| arm.proof == DispatchProof::Proven || arm.override_demoted)
        && matches!(
            answer.status,
            DispatchStatus::Resolved | DispatchStatus::Unproven
        );
    let unresolved_targets = answer.arms.is_empty()
        && answer.status == DispatchStatus::Unknown
        && answer.unnamed_boundaries.as_slice() == [DispatchBoundaryClass::Unresolved];
    answer.call_site_count == 1
        && (named_targets || unresolved_targets)
        && !answer.coverage.is_truncated()
        && answer.semantic_unsupported.is_none()
        && answer.exceeded_limit.is_none()
        && (answer.unnamed_boundaries.is_empty()
            || is_authored_override_residual(&answer.unnamed_boundaries))
        && answer.call_contexts.len() == 1
        && answer.call_contexts[0].unnamed_boundaries == answer.unnamed_boundaries
}

fn receiver_proof_can_close_dispatch(
    answer: &DispatchSiteAnswer,
    proof: &super::type_flow::ExactReceiverDispatchProof,
) -> bool {
    !proof.targets.is_empty() && dispatch_accepts_receiver_proof(answer)
}

fn receiver_proven_arms<'a>(
    analyzer: &dyn IAnalyzer,
    answer: &'a DispatchSiteAnswer,
    proof: &super::type_flow::ExactReceiverDispatchProof,
    source_target: Option<&CodeUnit>,
    semantic_target_id: Option<&str>,
) -> Option<Vec<&'a super::dispatch::DispatchArm>> {
    if !receiver_proof_can_close_dispatch(answer, proof) {
        return None;
    }
    if answer.arms.is_empty() {
        return Some(Vec::new());
    }
    let mut matched = Vec::new();
    for (class, declaration) in &proof.targets {
        let semantic_model_id = match declaration {
            MemberDeclaration::External(declaration) => {
                let [member_id] = declaration.symbol_ids() else {
                    return None;
                };
                Some(member_id.as_ref())
            }
            MemberDeclaration::Workspace(_) => None,
        };
        let candidates = answer
            .arms
            .iter()
            .filter(|arm| {
                receiver_proven_arm_for_target(
                    analyzer,
                    arm,
                    proof,
                    (class, declaration),
                    source_target,
                    semantic_target_id,
                    semantic_model_id,
                )
            })
            .collect::<Vec<_>>();
        let [arm] = candidates.as_slice() else {
            return None;
        };
        matched.push(*arm);
    }
    let matched_ids = matched
        .iter()
        .map(|arm| arm.target_id.as_str())
        .collect::<std::collections::HashSet<_>>();
    if matched_ids.len() != answer.arms.len()
        || answer
            .arms
            .iter()
            .any(|arm| !matched_ids.contains(arm.target_id.as_str()))
    {
        return None;
    }
    matched.sort_by(|left, right| left.target_id.cmp(&right.target_id));
    matched.dedup_by(|left, right| left.target_id == right.target_id);
    Some(matched)
}

fn receiver_proven_arm_for_target(
    analyzer: &dyn IAnalyzer,
    arm: &super::dispatch::DispatchArm,
    proof: &super::type_flow::ExactReceiverDispatchProof,
    target: (&ClassIdentity, &MemberDeclaration),
    source_target: Option<&CodeUnit>,
    semantic_target_id: Option<&str>,
    semantic_model_id: Option<&str>,
) -> bool {
    let (class, declaration) = target;
    if semantic_target_id.is_some_and(|target| target != arm.target_id)
        || source_target.is_some_and(|target| arm.target_unit.as_ref() != Some(target))
    {
        return false;
    }
    match (class, declaration) {
        (ClassIdentity::Workspace(_), MemberDeclaration::Workspace(declaration)) => {
            declaration.terminal_name() == proof.member
                && arm.target_unit.as_ref() == Some(declaration)
                && source_target.is_none_or(|target| target == declaration)
        }
        (ClassIdentity::External { .. }, MemberDeclaration::External(declaration)) => {
            let Some(identity) = arm.external_callee_identity.as_ref() else {
                return false;
            };
            let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
                return false;
            };
            let mut declaring_owners = Vec::new();
            let mut declared_member_ids = Vec::new();
            for symbol_id in declaration.symbol_ids() {
                let matched = overlay.symbols_with_id_for(symbol_id, "python");
                let [symbol] = matched.records.as_slice() else {
                    return false;
                };
                if symbol.id != symbol_id.as_ref()
                    || symbol.name != proof.member
                    || symbol.language != Language::Python.config_label()
                    || symbol.kind
                        != crate::analyzer::semantic_model::SemanticModelSymbolKind::Method
                    || !symbol.has_receiver()
                    || symbol.provenance.ambiguous
                {
                    return false;
                }
                let Some(owner_id) = symbol.owner_id.as_deref() else {
                    return false;
                };
                let owner = overlay.symbols_with_id_for(owner_id, "python");
                let [owner] = owner.records.as_slice() else {
                    return false;
                };
                if owner.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
                    || owner.language != Language::Python.config_label()
                    || owner.provenance.ambiguous
                {
                    return false;
                }
                declaring_owners.push(owner.qualified_name.clone());
                declared_member_ids.push(symbol.id.clone());
            }
            if declaring_owners.is_empty()
                || declaring_owners
                    .iter()
                    .any(|owner| *owner != declaring_owners[0])
            {
                return false;
            }
            let mut selected_symbols = Vec::new();
            if let Some(target) = arm.exact_external_target.as_ref() {
                selected_symbols.push(target.symbol());
            }
            if let Some(symbol) = semantic_model_id {
                selected_symbols.push(symbol);
            }
            source_target.is_none()
                && identity.owner_fqn() == declaring_owners[0]
                && identity.member() == proof.member
                && !selected_symbols.is_empty()
                && selected_symbols.iter().all(|selected| {
                    declared_member_ids
                        .iter()
                        .any(|declared| declared == selected)
                })
        }
        _ => false,
    }
}

#[derive(Clone)]
enum ModelCallBinding {
    Unique {
        python_constructor: bool,
        fixed_array_invocation:
            Option<crate::analyzer::semantic::call_binding::FixedArrayInvocation>,
        layout: FormalParameterLayout,
        receiver: CallReceiverBinding,
        key: Box<ModeledProcedureKey>,
        model_id: String,
        model_callable_id: String,
        pack_id: String,
        receiver_type_id: Option<String>,
        signature_id: String,
        signature: Box<crate::analyzer::semantic_model::Signature>,
        semantic_model_provenance: Arc<SemanticModelProvenance>,
        model_aliases: Vec<String>,
        /// `model_callable_id` names the known members of an overload family
        /// that no model certifies complete, so the binding is only possible
        /// (#10761).
        possible_family: bool,
    },
    CompatibleLayout {
        layout: FormalParameterLayout,
        receiver: CallReceiverBinding,
        key: Box<ModeledProcedureKey>,
        model_callable_id: String,
        formal_layout_id: String,
        pack_id: String,
        receiver_type_id: Option<String>,
        possible_family: bool,
        /// Known signatures have unpassed formals, whose defaults and names
        /// are not certified by a runtime-slot identity.
        runtime_slot_unpassed: bool,
    },
    Conflict,
    Incomplete {
        model_id: Option<String>,
        pack_id: Option<String>,
        reason: SemanticModelCallableIncompleteReason,
        semantic_model_provenance: Option<Arc<SemanticModelProvenance>>,
    },
    Empty,
    ConversionUnavailable {
        model_id: Option<String>,
        pack_id: Option<String>,
        reason: ConversionUnknown,
        semantic_model_provenance: Option<Arc<SemanticModelProvenance>>,
    },
    Unavailable,
}

/// The site diagnostic for a call bound through a possible overload family
/// (#10761): the model may omit the overload the code calls, so the binding
/// and anything it selects stay incomplete.
fn possible_family_binding_diagnostic(file: &ProjectFile) -> CodeQueryDiagnostic {
    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::single_file(file),
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness: Incompleteness::Content,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(file).config_label(),
        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
            "call_bindings semantic model callable family is not certified complete; \
                  the call binds its known members as a possible identity",
        ),
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    })
}

fn model_formal_layout(
    signature: &crate::analyzer::semantic_model::Signature,
    shape: &CallShapeValue,
) -> FormalParameterLayout {
    let slots = signature
        .parameters
        .iter()
        .map(|parameter| {
            let names = parameter.name.clone().into_iter().collect();
            let passing_mode = match parameter.passing_mode {
                ParameterPassingMode::PositionalOnly => FormalParameterPassingMode::PositionalOnly,
                ParameterPassingMode::PositionalOrNamed => {
                    FormalParameterPassingMode::PositionalOrNamed
                }
                ParameterPassingMode::NamedOnly => FormalParameterPassingMode::NamedOnly,
            };
            let variadic = parameter.variadic.then_some(match parameter.passing_mode {
                ParameterPassingMode::NamedOnly => FormalVariadicKind::Keyword,
                ParameterPassingMode::PositionalOnly | ParameterPassingMode::PositionalOrNamed => {
                    FormalVariadicKind::Positional
                }
            });
            FormalParameterSlot {
                names,
                // Model records have no source parameter range. The call
                // range is the only source-backed location available; it is
                // used only to keep default rows addressable.
                declaration_range: shape.report.outcome.range,
                receiver: false,
                variadic,
                passing_mode,
                default_range: parameter.optional.then_some(shape.report.outcome.range),
            }
        })
        .collect();
    crate::analyzer::semantic::call_binding::call_local_formal_layout(
        FormalParameterLayout {
            slots,
            python_binding: None,
        },
        shape.fixed_array_invocation,
    )
}

/// The declared formals the written actuals apply to: all of them, or for a
/// reduced-form extension call those after the receiver's `this` formal.
/// `None` when an extension signature declares no receiver formal.
fn written_formals(
    signature: &crate::analyzer::semantic_model::Signature,
    receiver_is_first_argument: bool,
) -> Option<std::borrow::Cow<'_, crate::analyzer::semantic_model::Signature>> {
    if !receiver_is_first_argument {
        return Some(std::borrow::Cow::Borrowed(signature));
    }
    let mut written = signature.clone();
    if written.parameters.is_empty() {
        return None;
    }
    written.parameters.remove(0);
    Some(std::borrow::Cow::Owned(written))
}

fn model_receiver_binding(
    has_receiver: bool,
    receiver_is_first_argument: bool,
    implicit_receiver: bool,
    shape: &CallShapeValue,
) -> CallReceiverBinding {
    if receiver_is_first_argument {
        // The resolver proved the reduced extension form, so the receiver
        // expression is written and fills the declared `this` formal.
        let range = shape
            .report
            .outcome
            .receiver_range
            .expect("a reduced-form extension call writes its receiver");
        CallReceiverBinding::Actual {
            range,
            declared_first_ordinary: true,
        }
    } else if has_receiver {
        if implicit_receiver && shape.report.outcome.receiver_range.is_none() {
            CallReceiverBinding::Implicit {
                declared_first_ordinary: false,
            }
        } else {
            shape
                .report
                .outcome
                .receiver_range
                .map(|range| CallReceiverBinding::Actual {
                    range,
                    declared_first_ordinary: false,
                })
                .unwrap_or(CallReceiverBinding::Unestablished {
                    range: shape.report.outcome.range,
                })
        }
    } else {
        CallReceiverBinding::Absent
    }
}

/// Whether this Java constructor's source facts state every actual position.
/// This can support formal binding without claiming that any overload applies.
fn exact_java_constructor_shape(shape: &CallShapeValue) -> bool {
    shape.report.outcome.coverage == CallShapeCoverage::Exact
        && shape.report.outcome.call_kind == CallKind::Constructor
        && shape.report.groups.len() <= 1
        && shape
            .report
            .groups
            .iter()
            .all(|group| group.kind == ArgumentListKind::Ordinary)
        && shape
            .report
            .arguments
            .iter()
            .all(|argument| argument.name.is_none() && !argument.spread)
}

fn model_call_bindings_for_receiver_proof(
    analyzer: &dyn IAnalyzer,
    proof: &super::type_flow::ExactReceiverDispatchProof,
    shape: &CallShapeValue,
) -> Option<Vec<ModelCallBinding>> {
    let mut bindings = Vec::new();
    let mut model_ids = std::collections::HashSet::new();
    let mut signature: Option<crate::analyzer::semantic_model::Signature> = None;
    for (class, declaration) in &proof.targets {
        let binding = model_call_binding_for_receiver_target(
            analyzer,
            class,
            declaration,
            &proof.member,
            shape,
        );
        let ModelCallBinding::Unique {
            model_id,
            signature: current_signature,
            ..
        } = &binding
        else {
            return None;
        };
        if signature
            .as_ref()
            .is_some_and(|signature| signature != current_signature.as_ref())
        {
            return None;
        }
        signature.get_or_insert_with(|| current_signature.as_ref().clone());
        if model_ids.insert(model_id.clone()) {
            bindings.push(binding);
        }
    }
    (!bindings.is_empty()).then_some(bindings)
}

fn model_call_binding_for_receiver_target(
    analyzer: &dyn IAnalyzer,
    class: &ClassIdentity,
    declaration: &MemberDeclaration,
    member_name: &str,
    shape: &CallShapeValue,
) -> ModelCallBinding {
    let (
        crate::analyzer::semantic::ClassIdentity::External {
            symbol_id: owner_id,
            ..
        },
        MemberDeclaration::External(declaration),
    ) = (class, declaration)
    else {
        return ModelCallBinding::Unavailable;
    };
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return ModelCallBinding::Unavailable;
    };
    let [member_id] = declaration.symbol_ids() else {
        return ModelCallBinding::Unavailable;
    };
    let matched_member = overlay.symbols_with_id_for(member_id, "python");
    let [member] = matched_member.records.as_slice() else {
        return ModelCallBinding::Unavailable;
    };
    if member.provenance.ambiguous
        || member_id.as_ref() != member.id
        || member.owner_id.is_none()
        || member.name != member_name
        || member.language != Language::Python.config_label()
        || !member.has_receiver()
        || member.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Method
        || !member.has_complete_callable_shape_evidence()
    {
        return ModelCallBinding::Unavailable;
    }
    let Some(declaring_owner_id) = member.owner_id.as_deref() else {
        return ModelCallBinding::Unavailable;
    };
    let declaring_owner_match = overlay.symbols_with_id_for(declaring_owner_id, "python");
    let [declaring_owner] = declaring_owner_match.records.as_slice() else {
        return ModelCallBinding::Unavailable;
    };
    if declaring_owner.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
        || declaring_owner.language != Language::Python.config_label()
        || declaring_owner.provenance.ambiguous
    {
        return ModelCallBinding::Unavailable;
    }
    let Some(signature) = member.structured_signature() else {
        return ModelCallBinding::Incomplete {
            model_id: Some(member.id.clone()),
            pack_id: Some(member.provenance.pack_id.clone()),
            reason: SemanticModelCallableIncompleteReason::MissingSignature,
            semantic_model_provenance: Some(Arc::new(member.provenance.clone())),
        };
    };
    let Ok(parameter_count) = u32::try_from(signature.parameters.len()) else {
        return ModelCallBinding::Unavailable;
    };
    let modeled_key = ModeledProcedureKey {
        ruby_is_static: None,
        ruby_workspace_source_path: None,
        language: Language::Python.config_label().to_owned(),
        owner: declaring_owner.qualified_name.clone(),
        member: member_name.to_owned(),
        has_receiver: true,
        parameter_count,
    };
    let key = SemanticModelCallableKey::new(
        &modeled_key.language,
        &modeled_key.owner,
        &modeled_key.member,
        modeled_key.has_receiver,
        modeled_key.parameter_count,
    );
    let matched = overlay.callable_for_application(key, &structured_model_application(shape));
    let Some(selected) = matched.unique() else {
        return ModelCallBinding::Unavailable;
    };
    if selected.id != member.id {
        return ModelCallBinding::Unavailable;
    }
    let model_callable_id = overlay
        .callable_family_id_for_target(key)
        .unwrap_or_else(|| member.id.clone());
    let signature_id = model_signature_id(&member.id, signature);
    ModelCallBinding::Unique {
        python_constructor: false,
        fixed_array_invocation: shape.fixed_array_invocation,
        layout: model_formal_layout(signature, shape),
        receiver: model_receiver_binding(true, false, false, shape),
        key: Box::new(modeled_key),
        model_id: member.id.clone(),
        model_callable_id,
        pack_id: member.provenance.pack_id.clone(),
        receiver_type_id: Some(owner_id.to_string()),
        signature_id,
        signature: Box::new(signature.clone()),
        semantic_model_provenance: Arc::new(member.provenance.clone()),
        model_aliases: member.aliases.clone(),
        possible_family: false,
    }
}

fn model_call_binding(
    analyzer: &dyn IAnalyzer,
    arm: &super::dispatch::DispatchArm,
    shape: &CallShapeValue,
    bindings: &mut CallBindingCache,
) -> ModelCallBinding {
    if let Some(binding) = model_python_constructor_binding(analyzer, arm, shape) {
        return binding;
    }
    let identity = arm.external_callee_identity.as_ref();
    let unmaterialized = arm.unmaterialized_target.as_ref();
    let Some((language, owner, member, has_receiver, arity)) = identity
        .and_then(|identity| {
            let has_receiver = arm
                .exact_external_target
                .as_ref()
                .map(|target| target.has_receiver())
                .or_else(|| unmaterialized.map(|target| target.has_receiver()))?;
            let arity = arm
                .exact_external_target
                .as_ref()
                .map(|target| target.parameter_count())
                .or_else(|| unmaterialized.map(|target| target.arity()))?;
            Some((
                identity.language().config_label(),
                identity.owner_fqn(),
                identity.member(),
                has_receiver,
                arity,
            ))
        })
        .or_else(|| {
            unmaterialized.map(|target| {
                (
                    target.language().semantic_pack_label(),
                    target.owner_fqn(),
                    target.member(),
                    target.has_receiver(),
                    target.arity(),
                )
            })
        })
        .or_else(|| {
            let identity = identity?;
            if identity.language() != Language::Java
                || identity.member() != "<init>"
                || !exact_java_constructor_shape(shape)
            {
                return None;
            }
            Some((
                identity.language().config_label(),
                identity.owner_fqn(),
                identity.member(),
                false,
                u32::try_from(shape.report.arguments.len()).ok()?,
            ))
        })
    else {
        return ModelCallBinding::Unavailable;
    };
    let modeled_key = ModeledProcedureKey {
        ruby_is_static: identity
            .and_then(|identity| identity.ruby_is_static())
            .or_else(|| unmaterialized.and_then(|target| target.ruby_is_static)),
        ruby_workspace_source_path: None,
        language: language.to_owned(),
        owner: owner.to_owned(),
        member: member.to_owned(),
        has_receiver,
        parameter_count: arity,
    };
    let receiver_is_first_argument =
        unmaterialized.is_some_and(|target| target.receiver_is_first_argument());
    model_call_binding_for_external_shape(
        analyzer,
        modeled_key,
        receiver_is_first_argument,
        unmaterialized.is_some_and(|target| target.implicit_receiver),
        arm.exact_external_target.as_ref(),
        unmaterialized.and_then(|target| target.selected_external_descriptor.as_ref()),
        unmaterialized.and_then(|target| target.type_argument_bindings.as_deref()),
        shape,
        bindings,
    )
}

fn model_call_binding_for_external_dispatch(
    analyzer: &dyn IAnalyzer,
    target: &crate::analyzer::usages::call_relations::ResolverOwnedExternalCallDispatch,
    shape: &CallShapeValue,
    bindings: &mut CallBindingCache,
) -> ModelCallBinding {
    let identity = target.identity();
    let modeled_key = ModeledProcedureKey {
        ruby_is_static: identity.ruby_is_static(),
        ruby_workspace_source_path: None,
        language: identity.language().config_label().to_owned(),
        owner: identity.owner_fqn().to_owned(),
        member: identity.member().to_owned(),
        has_receiver: target.has_receiver(),
        parameter_count: target.parameter_count(),
    };
    model_call_binding_for_external_shape(
        analyzer,
        modeled_key,
        target.receiver_is_first_argument(),
        target.implicit_receiver,
        None,
        target.selected_external_descriptor.as_ref(),
        target.type_argument_bindings.as_deref(),
        shape,
        bindings,
    )
}

/// `receiver_is_first_argument` marks a reduced-form extension call,
/// `v.M(args...)` to a static `M(this T v, ...)`: the receiver binds the first
/// declared formal, and the written actuals apply to the formals after it.
#[allow(clippy::too_many_arguments)]
fn model_call_binding_for_external_shape(
    analyzer: &dyn IAnalyzer,
    modeled_key: ModeledProcedureKey,
    receiver_is_first_argument: bool,
    implicit_receiver: bool,
    exact_external_target: Option<&crate::analyzer::semantic::ExactExternalProcedureTarget>,
    selected_descriptor: Option<&crate::analyzer::resolution::ExternalMemberIdentity>,
    type_argument_bindings: Option<&[(Box<str>, crate::analyzer::semantic_model::TypeRef)]>,
    shape: &CallShapeValue,
    bindings: &mut CallBindingCache,
) -> ModelCallBinding {
    if modeled_key.language == "ruby" && modeled_key.ruby_is_static.is_none() {
        return ModelCallBinding::Unavailable;
    }
    let implicit_receiver = implicit_receiver
        || (modeled_key.language == Language::Python.config_label()
            && modeled_key.member == "__init__"
            && modeled_key.has_receiver
            && shape.report.outcome.receiver_range.is_none());
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return ModelCallBinding::Unavailable;
    };
    let key = SemanticModelCallableKey::new(
        &modeled_key.language,
        &modeled_key.owner,
        &modeled_key.member,
        modeled_key.has_receiver,
        modeled_key.parameter_count,
    )
    .with_ruby_member_domain(modeled_key.ruby_is_static);
    // Decide the receiver convention from the whole owner/member family
    // before applying call arguments. Stub extraction retains `self`/`cls`
    // in the signature, while authored models may store it separately.
    let slot_family = (modeled_key.has_receiver
        && shape.report.outcome.receiver_range.is_some()
        && Language::from_config_label(&modeled_key.language)
            .and_then(crate::analyzer::languages::language_support)
            .is_some_and(|support| support.member_name_is_one_runtime_callable()))
    .then(|| overlay.callable_family_members_for_target(key))
    .flatten();
    let slot_receiver_first = slot_family.as_ref().is_some_and(|records| {
        crate::analyzer::semantic_model::overlay::runtime_slot_family_id(records).is_some()
            && records.iter().all(|record| {
                record.provenance.producer == crate::analyzer::semantic_model::model::PYTHON_STUB_PRODUCER_NAME
                    && record.provenance.extraction.as_ref().is_some_and(|extraction| {
                        extraction.kind == crate::analyzer::semantic_model::ArtifactExtractionKind::PythonStub
                    })
                    && record.receiver.is_none()
                    && record.structured_signature().and_then(|signature| signature.parameters.first())
                        .is_some_and(|parameter| matches!(parameter.name.as_deref(), Some("self" | "cls")))
            })
    });
    if slot_receiver_first && let Some(descriptor) = selected_descriptor {
        // A record-specific proof cannot borrow a different provider's
        // receiver convention. An untranslatable descriptor stays open.
        let Some(active) = analyzer.active_semantic_model_snapshot() else {
            return ModelCallBinding::Unavailable;
        };
        let Some((provider, record)) =
            crate::analyzer::store::active_models::selected_external_descriptor(
                active.active_models(),
                descriptor,
                &modeled_key.language,
            )
            .ok()
            .flatten()
        else {
            return ModelCallBinding::Unavailable;
        };
        if !slot_family.as_ref().is_some_and(|family| {
            family.iter().any(|symbol| {
                symbol.provenance.pack_digest == provider && symbol.provenance.record_id == record
            })
        }) {
            return ModelCallBinding::Unavailable;
        }
    }
    let receiver_is_first_argument = receiver_is_first_argument || slot_receiver_first;
    let mut application = structured_model_application(shape);
    if receiver_is_first_argument
        && let SemanticModelCallApplication::Written {
            positional_count, ..
        } = &mut application
    {
        *positional_count = positional_count
            .checked_add(1)
            .expect("a written positional count leaves room for the receiver");
    }
    let Some(selected) =
        selected_model_callable(analyzer, &overlay, key, selected_descriptor, &application)
    else {
        return ModelCallBinding::Unavailable;
    };
    let visible_receiver_type_id = selected.visible_receiver_type_id;
    if selected_descriptor.is_some_and(|descriptor| descriptor.hidden_owner_record_id.is_some())
        && visible_receiver_type_id.is_none()
    {
        return ModelCallBinding::Unavailable;
    }
    let mut matched = selected.matched;
    let mut model_callable_id = selected.family_id;
    // An overload family that no model certifies complete still answers the
    // call from its known members. Bind that answer under the possible
    // family identity, which never equals a proven one, and let the site
    // report the binding incomplete (#10761). A family whose known members
    // span packs or owners has no possible identity and stays incomplete.
    let mut possible_family = false;
    if matched.disposition
        == SemanticModelCallableDisposition::Incomplete(
            SemanticModelCallableIncompleteReason::PartialModel,
        )
        && let Some(possible) = matched.possible
        && let Some(possible_id) = selected.possible_family_id
    {
        matched.disposition = possible;
        model_callable_id = Some(possible_id);
        possible_family = true;
    }
    // A known subset of an open family cannot certify invocation form.
    let mut certified_shape = shape.clone();
    let runtime_slot_layout =
        matched.disposition == SemanticModelCallableDisposition::RuntimeSlotLayout;
    if possible_family || runtime_slot_layout {
        certified_shape.fixed_array_invocation = None;
    }
    let shape = &certified_shape;
    let exact_target_matches = |symbol: &crate::analyzer::semantic_model::SemanticModelSymbol| {
        exact_external_target.is_none_or(|target| {
            symbol.has_exact_artifact_locator(target.procedure().path().as_str(), target.symbol())
        })
    };
    let language = crate::analyzer::common::language_for_file(&shape.report.outcome.file);
    let selects_by_argument_types = matches!(language, Language::Java | Language::CSharp);
    // Overloads of one owner whose binding layouts differ, such as
    // PrintWriter.format(String, Object...) and format(Locale, String,
    // Object...) for three actuals, are told apart only by the actuals'
    // types (#10812). As for a unique layout match (#9981), only a proven
    // rejection removes an overload: one survivor is the overload the code
    // calls, and several survivors go to positive selection below, which
    // reports the binding incomplete when it cannot decide. Conflicting
    // owners stay a conflict.
    //
    // A conflict can retain one exact candidate when another owner's
    // same-named member mismatched this application. One record is not a
    // same-owner overload family, so never narrow that conflict.
    let same_owner_overloads = matched.disposition == SemanticModelCallableDisposition::Conflict
        && selects_by_argument_types
        && matched.records.len() > 1
        && matched
            .records
            .windows(2)
            .all(|pair| pair[0].owner_id == pair[1].owner_id);
    if same_owner_overloads {
        let mut survivors = Vec::new();
        for candidate in &matched.records {
            let Some(signature) = candidate.structured_signature() else {
                return ModelCallBinding::Unavailable;
            };
            let Some(written) = written_formals(signature, receiver_is_first_argument) else {
                return ModelCallBinding::Unavailable;
            };
            match bindings.model_signature_rejects_call(
                analyzer,
                &shape.report,
                shape
                    .source()
                    .map(|source| (&shape.report.outcome.file, source)),
                &written,
            ) {
                Ok(true) => {}
                Ok(false) => survivors.push(Arc::clone(candidate)),
                Err(reason) => {
                    return ModelCallBinding::ConversionUnavailable {
                        model_id: None,
                        pack_id: Some(candidate.provenance.pack_id.clone()),
                        reason,
                        semantic_model_provenance: Some(Arc::new(candidate.provenance.clone())),
                    };
                }
            }
        }
        if survivors.is_empty() {
            let first = &matched.records[0];
            return ModelCallBinding::ConversionUnavailable {
                model_id: None,
                pack_id: Some(first.provenance.pack_id.clone()),
                reason: ConversionUnknown::SignatureApplicability,
                semantic_model_provenance: Some(Arc::new(first.provenance.clone())),
            };
        }
        matched.disposition = if survivors.len() == 1 {
            SemanticModelCallableDisposition::Unique
        } else {
            SemanticModelCallableDisposition::Conflict
        };
        matched.records = survivors;
    }
    let provenance = matched
        .records
        .first()
        .map(|symbol| Arc::new(symbol.provenance.clone()));
    // An unresolved constructor overload family has no selected constructor
    // identity. Its first record is merely storage order. Other callable
    // families retain their existing model-record attribution.
    let model_id = (shape.report.outcome.call_kind != CallKind::Constructor
        || matched.records.len() == 1)
        .then(|| matched.records.first().map(|symbol| symbol.id.clone()))
        .flatten();
    match matched.disposition {
        SemanticModelCallableDisposition::Unique => {
            let Some(symbol) = matched.unique() else {
                return ModelCallBinding::Unavailable;
            };
            if !exact_target_matches(&symbol) {
                return ModelCallBinding::Conflict;
            }
            let Some(signature) = symbol.structured_signature() else {
                return ModelCallBinding::Incomplete {
                    model_id: model_id.clone(),
                    pack_id: provenance.as_ref().map(|value| value.pack_id.clone()),
                    reason: SemanticModelCallableIncompleteReason::MissingSignature,
                    semantic_model_provenance: provenance,
                };
            };
            let Some(model_provenance) = provenance else {
                return ModelCallBinding::Unavailable;
            };
            let Some(written) = written_formals(signature, receiver_is_first_argument) else {
                return ModelCallBinding::Unavailable;
            };
            // A unique layout match is not an applicable overload: the code may
            // call a same-arity member the model never declared (#9981).
            let rejection = match bindings.model_signature_rejects_call(
                analyzer,
                &shape.report,
                shape
                    .source()
                    .map(|source| (&shape.report.outcome.file, source)),
                &written,
            ) {
                Ok(false) => None,
                Ok(true) => Some(ConversionUnknown::SignatureApplicability),
                Err(reason) => Some(reason),
            };
            if let Some(reason) = rejection {
                return ModelCallBinding::ConversionUnavailable {
                    model_id,
                    pack_id: Some(model_provenance.pack_id.clone()),
                    reason,
                    semantic_model_provenance: Some(model_provenance),
                };
            }
            let layout = model_formal_layout(signature, shape);
            let receiver = model_receiver_binding(
                modeled_key.has_receiver,
                receiver_is_first_argument,
                implicit_receiver,
                shape,
            );
            let model_id = symbol.id.clone();
            let pack_id = model_provenance.pack_id.clone();
            let signature_id = model_signature_id(&model_id, signature);
            let signature = bound_model_signature(&written, type_argument_bindings);
            let Some(model_callable_id) = model_callable_id else {
                return ModelCallBinding::Conflict;
            };
            let receiver_type_id = modeled_key
                .has_receiver
                .then(|| {
                    visible_receiver_type_id
                        .clone()
                        .or_else(|| symbol.owner_id.clone())
                })
                .flatten();
            ModelCallBinding::Unique {
                python_constructor: false,
                fixed_array_invocation: shape.fixed_array_invocation,
                layout,
                receiver,
                key: Box::new(modeled_key),
                model_id,
                model_callable_id,
                pack_id,
                receiver_type_id,
                signature_id,
                signature: Box::new(signature),
                semantic_model_provenance: model_provenance,
                model_aliases: symbol.aliases.clone(),
                possible_family,
            }
        }
        SemanticModelCallableDisposition::RuntimeSlotLayout
        | SemanticModelCallableDisposition::CompatibleLayout
        | SemanticModelCallableDisposition::Conflict => {
            // Only the same-owner overloads narrowed above reach selection as
            // a conflict.
            if matched.disposition == SemanticModelCallableDisposition::Conflict
                && !same_owner_overloads
            {
                return ModelCallBinding::Conflict;
            }
            let Some(symbol) = matched.records.first().cloned() else {
                return ModelCallBinding::Unavailable;
            };
            let Some(signature) = symbol.structured_signature() else {
                return ModelCallBinding::Unavailable;
            };
            let Some(model_callable_id) = model_callable_id else {
                return ModelCallBinding::Conflict;
            };
            let Some(pack_id) = matched
                .records
                .iter()
                .map(|candidate| candidate.provenance.pack_id.as_str())
                .reduce(|left, right| if left == right { left } else { "" })
                .filter(|pack_id| !pack_id.is_empty())
                .map(str::to_owned)
            else {
                return ModelCallBinding::Conflict;
            };
            if runtime_slot_layout || !selects_by_argument_types {
                let (mut layout, formal_layout_id) = if runtime_slot_layout {
                    (
                        model_formal_layout(signature, shape),
                        model_common_layout_id(&model_callable_id, shape.report.arguments.len()),
                    )
                } else {
                    use crate::analyzer::semantic_model::{
                        SemanticModelArgumentBinding, bind_semantic_model_arguments,
                    };

                    let unavailable = || ModelCallBinding::ConversionUnavailable {
                        model_id: None,
                        pack_id: Some(pack_id.clone()),
                        reason: ConversionUnknown::SignatureApplicability,
                        semantic_model_provenance: None,
                    };
                    let mut consensus = signature.clone();
                    let mut ordinals = None;
                    let mut signatures = Vec::with_capacity(matched.records.len());
                    for candidate in &matched.records {
                        let Some(candidate_signature) = candidate.structured_signature() else {
                            return unavailable();
                        };
                        let SemanticModelArgumentBinding::Exact { parameter_ordinals } =
                            bind_semantic_model_arguments(candidate_signature, &application)
                        else {
                            return unavailable();
                        };
                        if ordinals
                            .as_ref()
                            .is_some_and(|known| *known != parameter_ordinals)
                        {
                            return unavailable();
                        }
                        ordinals = Some(parameter_ordinals);
                        assert_eq!(
                            consensus.parameters.len(),
                            candidate_signature.parameters.len()
                        );
                        for (slot, other) in consensus
                            .parameters
                            .iter_mut()
                            .zip(&candidate_signature.parameters)
                        {
                            if slot.name != other.name {
                                slot.name = None;
                            }
                        }
                        signatures.push(
                            serde_json::to_vec(candidate_signature)
                                .expect("model signatures are serializable"),
                        );
                    }
                    // A keyword must also bind through the names we can publish.
                    if !matches!(bind_semantic_model_arguments(&consensus, &application),
                    SemanticModelArgumentBinding::Exact { parameter_ordinals } if Some(&parameter_ordinals) == ordinals.as_ref())
                    {
                        return unavailable();
                    }
                    let layout = model_formal_layout(&consensus, shape);
                    let slots = crate::analyzer::semantic::call_binding::OrdinaryFormalSlots::of(
                        &layout, false,
                    );
                    let Some((positional_count, named_labels, _)) = application.written() else {
                        return unavailable();
                    };
                    let actual_ordinals = (0..positional_count)
                        .map(|position| {
                            slots
                                .slot_for(None, Some(position), false)
                                .map(|(index, _)| index)
                        })
                        .chain(named_labels.iter().map(|name| {
                            slots
                                .slot_for(Some(name), None, false)
                                .map(|(index, _)| index)
                        }))
                        .collect::<Option<Vec<_>>>();
                    if actual_ordinals != ordinals {
                        return unavailable();
                    }
                    signatures.sort_unstable();
                    signatures.dedup();
                    let mut digest =
                        LengthDelimitedDigest::new(b"bifrost.code_query.model_family_layout.v1");
                    digest.push(model_callable_id.as_bytes());
                    for encoded in signatures {
                        digest.push(&encoded);
                    }
                    (layout, digest.finish().to_string())
                };
                let receiver_type_id = modeled_key
                    .has_receiver
                    .then(|| {
                        visible_receiver_type_id
                            .clone()
                            .or_else(|| symbol.owner_id.clone())
                    })
                    .flatten();
                let mut runtime_slot_unpassed = false;
                if runtime_slot_layout {
                    // A slot proves positional ordinals only. An omitted
                    // signature may change names, defaults and even the
                    // existence of any unpassed formal.
                    let written =
                        shape.report.arguments.len() + usize::from(receiver_is_first_argument);
                    runtime_slot_unpassed = layout.slots.len() > written;
                    layout.slots.truncate(written);
                    for slot in &mut layout.slots {
                        slot.names.clear();
                        slot.default_range = None;
                    }
                }
                return ModelCallBinding::CompatibleLayout {
                    layout,
                    receiver: model_receiver_binding(
                        modeled_key.has_receiver,
                        receiver_is_first_argument,
                        implicit_receiver,
                        shape,
                    ),
                    key: Box::new(modeled_key),
                    model_callable_id: model_callable_id.clone(),
                    formal_layout_id,
                    pack_id,
                    receiver_type_id,
                    possible_family,
                    runtime_slot_unpassed,
                };
            }
            let candidates = matched
                .records
                .iter()
                .filter(|candidate| exact_target_matches(candidate))
                .filter_map(|candidate| {
                    let signature = candidate.structured_signature()?;
                    let written = written_formals(signature, receiver_is_first_argument)?;
                    Some((
                        candidate.id.clone(),
                        bound_model_signature(&written, type_argument_bindings),
                    ))
                })
                .collect::<Vec<_>>();
            if exact_external_target.is_some() && candidates.is_empty() {
                return ModelCallBinding::Conflict;
            }
            match bindings.select_model_signature(
                analyzer,
                &shape.report,
                shape
                    .source()
                    .map(|source| (&shape.report.outcome.file, source)),
                &candidates,
            ) {
                Ok(Some((selected_model_id, selected_signature, fixed))) => {
                    let mut selected_shape = shape.clone();
                    selected_shape.fixed_array_invocation = fixed.filter(|_| !possible_family);
                    let shape = &selected_shape;
                    let Some(selected_symbol) = matched
                        .records
                        .iter()
                        .find(|candidate| candidate.id == selected_model_id)
                    else {
                        return ModelCallBinding::Unavailable;
                    };
                    let receiver_type_id = if modeled_key.has_receiver {
                        visible_receiver_type_id
                            .clone()
                            .or_else(|| selected_symbol.owner_id.clone())
                    } else {
                        None
                    };
                    // The id names the declared signature so summaries and
                    // ports keyed by it do not move with the call's bindings.
                    let Some(declared_signature) = selected_symbol.structured_signature() else {
                        return ModelCallBinding::Unavailable;
                    };
                    let signature_id = model_signature_id(&selected_model_id, declared_signature);
                    let layout = if receiver_is_first_argument {
                        model_formal_layout(
                            &bound_model_signature(declared_signature, type_argument_bindings),
                            shape,
                        )
                    } else {
                        model_formal_layout(&selected_signature, shape)
                    };
                    ModelCallBinding::Unique {
                        python_constructor: false,
                        fixed_array_invocation: shape.fixed_array_invocation,
                        layout,
                        receiver: model_receiver_binding(
                            modeled_key.has_receiver,
                            receiver_is_first_argument,
                            implicit_receiver,
                            shape,
                        ),
                        key: Box::new(modeled_key),
                        model_id: selected_model_id,
                        model_callable_id,
                        pack_id,
                        receiver_type_id,
                        signature_id,
                        signature: Box::new(selected_signature),
                        semantic_model_provenance: Arc::new(selected_symbol.provenance.clone()),
                        model_aliases: selected_symbol.aliases.clone(),
                        possible_family,
                    }
                }
                Ok(None) => ModelCallBinding::ConversionUnavailable {
                    model_id: model_id.clone(),
                    pack_id: Some(pack_id),
                    reason: ConversionUnknown::SignatureApplicability,
                    semantic_model_provenance: provenance,
                },
                Err(reason) => ModelCallBinding::ConversionUnavailable {
                    model_id: model_id.clone(),
                    pack_id: Some(pack_id),
                    reason,
                    semantic_model_provenance: provenance,
                },
            }
        }
        SemanticModelCallableDisposition::Incomplete(reason) => ModelCallBinding::Incomplete {
            model_id,
            pack_id: provenance.as_ref().map(|value| value.pack_id.clone()),
            reason,
            semantic_model_provenance: provenance,
        },
        SemanticModelCallableDisposition::Empty => ModelCallBinding::Empty,
    }
}

/// Substitute the type arguments that exact call selection bound into the
/// declared formals, once, so overload selection and the per-actual
/// conversion proof see the same types. A formal that cannot be substituted
/// keeps its declared type. Bindings that carry a wildcard or an unknown type
/// are not exact, so every declared formal is kept. No bindings means the
/// declared signature.
fn bound_model_signature(
    signature: &crate::analyzer::semantic_model::Signature,
    type_argument_bindings: Option<&[(Box<str>, crate::analyzer::semantic_model::TypeRef)]>,
) -> crate::analyzer::semantic_model::Signature {
    use crate::analyzer::semantic_model::TypeRef;
    let Some(type_argument_bindings) = type_argument_bindings else {
        return signature.clone();
    };
    let mut inexact = false;
    crate::analyzer::semantic::common::visit_type_refs(
        type_argument_bindings.iter().map(|(_, term)| term),
        |term| inexact |= matches!(term, TypeRef::Wildcard { .. } | TypeRef::Unknown),
    );
    if inexact {
        return signature.clone();
    }
    let bindings = type_argument_bindings
        .iter()
        .map(|(name, term)| (name.to_string(), term.clone()))
        .collect::<std::collections::HashMap<_, _>>();
    let mut bound = signature.clone();
    for parameter in &mut bound.parameters {
        if let Some(term) = parameter.r#type.substitute(&bindings, 64) {
            parameter.r#type = term;
        }
    }
    bound
}

/// Bind a direct active-model class call through that class's declared
/// `__init__` signature. Python model signatures store the receiver separately
/// from ordinary parameters, so the allocated instance is implicit and does
/// not consume a formal slot.
fn model_python_constructor_binding(
    analyzer: &dyn IAnalyzer,
    arm: &super::dispatch::DispatchArm,
    shape: &CallShapeValue,
) -> Option<ModelCallBinding> {
    let (owner_fqn, member) = if let Some(identity) = arm.external_callee_identity.as_ref() {
        if identity.language() != Language::Python {
            return None;
        }
        (identity.owner_fqn(), identity.member())
    } else {
        let target = arm.unmaterialized_target.as_ref()?;
        if target.language().language() != Language::Python
            || !target.has_resolver_owned_call_shape()
            || target.has_receiver()
        {
            return None;
        }
        (target.owner_fqn(), target.member())
    };
    let overlay = analyzer.semantic_model_overlay_read().published()?;
    let canonical = format!("{owner_fqn}.{member}");
    let classes = overlay
        .symbols_named_for(&canonical, "python")
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.qualified_name == canonical
                && symbol.language == Language::Python.config_label()
                && symbol.kind == crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
                && symbol.owner_id.is_none()
                && !symbol.provenance.ambiguous
        })
        .collect::<Vec<_>>();
    let [class] = classes.as_slice() else {
        return None;
    };
    let (initializer, declaring_class) = python_constructor_initializer(&overlay, class)?;
    let signature = initializer.structured_signature()?;
    let parameter_count = u32::try_from(signature.parameters.len()).ok()?;
    let modeled_key = ModeledProcedureKey {
        ruby_is_static: None,
        ruby_workspace_source_path: None,
        language: Language::Python.config_label().to_owned(),
        owner: declaring_class.qualified_name.clone(),
        member: "__init__".to_owned(),
        has_receiver: true,
        parameter_count,
    };
    // C3 has already selected the unique active initializer declaration.
    // Keep its signature even when this call's actuals do not match: RQL must
    // report the bad keyword or argument against that declaration.
    let key = SemanticModelCallableKey::new(
        &modeled_key.language,
        &modeled_key.owner,
        &modeled_key.member,
        true,
        parameter_count,
    );
    let model_callable_id = overlay
        .callable_family_id_for_target(key)
        .unwrap_or_else(|| initializer.id.clone());
    let signature_id = model_signature_id(&initializer.id, signature);
    Some(ModelCallBinding::Unique {
        python_constructor: true,
        fixed_array_invocation: shape.fixed_array_invocation,
        layout: model_formal_layout(signature, shape),
        receiver: model_receiver_binding(true, false, true, shape),
        key: Box::new(modeled_key),
        model_id: initializer.id.clone(),
        model_callable_id,
        pack_id: initializer.provenance.pack_id.clone(),
        receiver_type_id: Some(class.id.clone()),
        signature_id,
        signature: Box::new(signature.clone()),
        semantic_model_provenance: Arc::new(initializer.provenance.clone()),
        model_aliases: initializer.aliases.clone(),
        possible_family: false,
    })
}

#[derive(Debug)]
struct PythonConstructorMroFrame {
    class_id: String,
    bases: Option<Vec<String>>,
    next_base: usize,
}

fn python_constructor_initializer(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    class: &std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>,
) -> Option<(
    std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>,
    std::sync::Arc<crate::analyzer::semantic_model::SemanticModelSymbol>,
)> {
    let direct_members = overlay.members_of_for(&class.id, "python");
    if matches!(
        direct_members.disposition,
        crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
    ) {
        return None;
    }
    let mut direct_initializers = direct_members
        .records
        .into_iter()
        .filter(|symbol| {
            symbol.owner_id.as_deref() == Some(class.id.as_str())
                && symbol.name == "__init__"
                && symbol.language == Language::Python.config_label()
        })
        .collect::<Vec<_>>();
    direct_initializers.sort_by(|left, right| left.id.cmp(&right.id));
    direct_initializers.dedup_by(|left, right| left.id == right.id);
    if !direct_initializers.is_empty() {
        let [initializer] = direct_initializers.as_slice() else {
            return None;
        };
        // One direct declaration with complete callable-shape evidence is
        // the initializer, as for any other Python model member: the
        // publishing pack's completeness says nothing about this callable,
        // and stdlib packs are partial (#11329). Only the inherited search
        // below, which relies on classes declaring no `__init__`, needs
        // complete class surfaces.
        if initializer.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Method
            || !initializer.has_receiver()
            || initializer.provenance.ambiguous
            || !initializer.has_complete_callable_shape_evidence()
            || initializer.provenance.pack_id != class.provenance.pack_id
        {
            return None;
        }
        return Some((
            std::sync::Arc::clone(initializer),
            std::sync::Arc::clone(class),
        ));
    }
    if class.provenance.completeness != SemanticModelCompleteness::Complete
        || !overlay.joined_member_inventory_complete(class)
    {
        return None;
    }
    let mro = python_constructor_class_mro(overlay, &class.id)?;
    for class_id in mro.into_iter().skip(1) {
        let declaring_class_match = overlay.symbols_with_id_for(&class_id, "python");
        let [declaring_class] = declaring_class_match.records.as_slice() else {
            return None;
        };
        let members = overlay.members_of_for(&class_id, "python");
        if matches!(
            members.disposition,
            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let mut initializers = members
            .records
            .into_iter()
            .filter(|symbol| {
                symbol.owner_id.as_deref() == Some(class_id.as_str())
                    && symbol.name == "__init__"
                    && symbol.language == Language::Python.config_label()
            })
            .collect::<Vec<_>>();
        initializers.sort_by(|left, right| left.id.cmp(&right.id));
        initializers.dedup_by(|left, right| left.id == right.id);
        if initializers.is_empty() {
            if !overlay.joined_member_inventory_complete(declaring_class) {
                return None;
            }
            continue;
        }
        let [initializer] = initializers.as_slice() else {
            return None;
        };
        if declaring_class.provenance.completeness != SemanticModelCompleteness::Complete
            || overlay
                .gapped_member_surface(&declaring_class.qualified_name, "__init__")
                .is_some()
            || initializer.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Method
            || !initializer.has_receiver()
            || initializer.provenance.ambiguous
            || initializer.provenance.completeness != SemanticModelCompleteness::Complete
            || !initializer.has_complete_callable_shape_evidence()
            || initializer.provenance.pack_id != declaring_class.provenance.pack_id
        {
            return None;
        }
        return Some((
            std::sync::Arc::clone(initializer),
            std::sync::Arc::clone(declaring_class),
        ));
    }
    None
}

fn python_constructor_class_mro(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    root_id: &str,
) -> Option<Vec<String>> {
    let mut linearizations = HashMap::<String, Vec<String>>::default();
    let mut visiting = HashSet::<String>::default();
    let mut stack = vec![PythonConstructorMroFrame {
        class_id: root_id.to_owned(),
        bases: None,
        next_base: 0,
    }];
    visiting.insert(root_id.to_owned());
    while !stack.is_empty() {
        let top = stack.len() - 1;
        if stack[top].bases.is_none() {
            let class_id = stack[top].class_id.clone();
            let class_match = overlay.symbols_with_id_for(&class_id, "python");
            let [class] = class_match.records.as_slice() else {
                return None;
            };
            if class.language != Language::Python.config_label()
                || class.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
                || class.provenance.ambiguous
                || class.provenance.completeness != SemanticModelCompleteness::Complete
                || overlay
                    .gapped_member_surface(&class.qualified_name, "__init__")
                    .is_some()
            {
                return None;
            }
            stack[top].bases = Some(python_constructor_direct_bases(overlay, class)?);
        }
        let bases = stack[top].bases.as_ref().expect("bases were initialized");
        if stack[top].next_base < bases.len() {
            let base = bases[stack[top].next_base].clone();
            stack[top].next_base += 1;
            if linearizations.contains_key(&base) {
                continue;
            }
            if !visiting.insert(base.clone()) {
                return None;
            }
            stack.push(PythonConstructorMroFrame {
                class_id: base,
                bases: None,
                next_base: 0,
            });
            continue;
        }

        let frame = stack.pop().expect("the MRO stack is nonempty");
        let bases = frame.bases.expect("bases were initialized");
        let mut sequences = bases
            .iter()
            .map(|base| linearizations.get(base).cloned())
            .collect::<Option<Vec<_>>>()?;
        sequences.push(bases.clone());
        let mut merged = Vec::new();
        loop {
            sequences.retain(|sequence| !sequence.is_empty());
            if sequences.is_empty() {
                break;
            }
            let candidate = sequences.iter().find_map(|sequence| {
                let head = sequence.first()?;
                (!sequences
                    .iter()
                    .any(|other| other.iter().skip(1).any(|tail| tail == head)))
                .then(|| head.clone())
            })?;
            merged.push(candidate.clone());
            for sequence in &mut sequences {
                if sequence.first() == Some(&candidate) {
                    sequence.remove(0);
                }
            }
        }
        let mut linearization = Vec::with_capacity(merged.len() + 1);
        linearization.push(frame.class_id.clone());
        linearization.extend(merged);
        visiting.remove(&frame.class_id);
        linearizations.insert(frame.class_id, linearization);
    }
    linearizations.remove(root_id)
}

fn python_constructor_direct_bases(
    overlay: &crate::analyzer::semantic_model::SemanticModelOverlay,
    class: &crate::analyzer::semantic_model::SemanticModelSymbol,
) -> Option<Vec<String>> {
    if class.qualified_name == "builtins.object" {
        return Some(Vec::new());
    }
    let relations = overlay.relations_from_for(&class.id, "python");
    if matches!(
        relations.disposition,
        crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
    ) {
        return None;
    }
    let relations = relations
        .records
        .into_iter()
        .filter(|relation| relation.kind == "extends")
        .collect::<Vec<_>>();
    if relations.is_empty() {
        return Some(Vec::new());
    }
    let mut ordered = relations;
    if ordered.len() > 1
        && ordered
            .iter()
            .any(|relation| relation.declaration_ordinal.is_none())
    {
        return None;
    }
    ordered.sort_by_key(|relation| relation.declaration_ordinal.unwrap_or(0));
    if ordered
        .windows(2)
        .any(|pair| pair[0].declaration_ordinal == pair[1].declaration_ordinal)
        || ordered.iter().any(|relation| {
            relation.provenance.ambiguous
                || relation.provenance.completeness != SemanticModelCompleteness::Complete
        })
    {
        return None;
    }
    let mut bases = Vec::with_capacity(ordered.len());
    for relation in ordered {
        let base_match = overlay.symbols_with_id_for(&relation.to, "python");
        if matches!(
            base_match.disposition,
            crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
        ) {
            return None;
        }
        let no_id_match = base_match.records.is_empty();
        let records = if no_id_match {
            let named = overlay.symbols_named_for(&relation.to, "python");
            if matches!(
                named.disposition,
                crate::analyzer::semantic_model::SemanticModelOverlayDisposition::Open(_)
            ) {
                return None;
            }
            named
                .records
                .into_iter()
                .filter(|symbol| {
                    symbol.qualified_name == relation.to
                        || symbol.aliases.iter().any(|alias| alias == &relation.to)
                })
                .collect::<Vec<_>>()
        } else {
            base_match.records
        };
        let [base] = records.as_slice() else {
            if relation.to == "builtins.object" && no_id_match {
                continue;
            }
            return None;
        };
        if base.language != Language::Python.config_label()
            || base.kind != crate::analyzer::semantic_model::SemanticModelSymbolKind::Class
            || base.provenance.ambiguous
            || base.provenance.completeness != SemanticModelCompleteness::Complete
        {
            return None;
        }
        bases.push(base.id.clone());
    }
    Some(bases)
}

/// Whether every written actual is either bound exactly or classified as a
/// definite arity/name mismatch against the selected formal layout.
/// `CallBindingCoverage` keeps its narrower meaning: known mismatches remain
/// `partial` or `unknown`, since they do not bind to a formal.
fn actual_binding_classification_is_complete(report: &CallBindingReport) -> bool {
    let mut actual_count = 0usize;
    let mut known_mismatch_count = 0usize;
    for row in &report.rows {
        if row.argument_id.is_some() {
            actual_count += 1;
            match (row.mapping, row.reason) {
                (CallBindingMapping::Exact, None) => {}
                (
                    CallBindingMapping::Incomplete,
                    Some(
                        crate::analyzer::usages::call_binding::CallBindingReason::NoMatchingFormal
                        | crate::analyzer::usages::call_binding::CallBindingReason::UnknownKeyword,
                    ),
                ) => known_mismatch_count += 1,
                _ => return false,
            }
        } else if row.mapping != CallBindingMapping::Exact || row.reason.is_some() {
            return false;
        }
    }
    if actual_count != report.actual_count
        || report.bound_count + known_mismatch_count != report.actual_count
    {
        return false;
    }
    if known_mismatch_count == 0 {
        report.coverage == CallBindingCoverage::Exhaustive
    } else {
        matches!(
            report.coverage,
            CallBindingCoverage::Partial | CallBindingCoverage::Unknown
        )
    }
}

enum SourceTargetModelProvenance {
    Absent,
    Exact {
        model_id: String,
        model_aliases: Vec<String>,
        model_callable_id: String,
        receiver_type_id: Option<String>,
        provenance: Arc<SemanticModelProvenance>,
        key: ModeledProcedureKey,
    },
    Incomplete {
        model_id: Option<String>,
        provenance: Option<Arc<SemanticModelProvenance>>,
    },
}

fn model_provenance_for_source_target(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
) -> SourceTargetModelProvenance {
    let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
        return SourceTargetModelProvenance::Absent;
    };
    let Some(key) =
        crate::analyzer::usages::effects::modeled_procedure_key_for_unit(analyzer, target)
    else {
        return SourceTargetModelProvenance::Absent;
    };
    let model_callable_id = overlay.callable_family_id_for_target(
        SemanticModelCallableKey::new(
            &key.language,
            &key.owner,
            &key.member,
            key.has_receiver,
            key.parameter_count,
        )
        .with_ruby_member_domain(key.ruby_is_static),
    );
    let matched = overlay.callable_for_target(
        SemanticModelCallableKey::new(
            &key.language,
            &key.owner,
            &key.member,
            key.has_receiver,
            key.parameter_count,
        )
        .with_ruby_member_domain(key.ruby_is_static),
    );
    let incomplete_provenance = matched
        .records
        .first()
        .map(|symbol| Arc::new(symbol.provenance.clone()));
    let Some(symbol) = matched.unique() else {
        return match matched.disposition {
            SemanticModelCallableDisposition::Empty => SourceTargetModelProvenance::Absent,
            SemanticModelCallableDisposition::Unique => unreachable!("unique match has a record"),
            SemanticModelCallableDisposition::RuntimeSlotLayout => {
                SourceTargetModelProvenance::Incomplete {
                    model_id: None,
                    provenance: None,
                }
            }
            SemanticModelCallableDisposition::CompatibleLayout => {
                SourceTargetModelProvenance::Incomplete {
                    model_id: None,
                    provenance: None,
                }
            }
            SemanticModelCallableDisposition::Conflict => SourceTargetModelProvenance::Incomplete {
                model_id: None,
                provenance: None,
            },
            SemanticModelCallableDisposition::Incomplete(_) => {
                SourceTargetModelProvenance::Incomplete {
                    model_id: matched.records.first().map(|symbol| symbol.id.clone()),
                    provenance: incomplete_provenance,
                }
            }
        };
    };
    debug_assert!(!symbol.provenance.ambiguous);
    SourceTargetModelProvenance::Exact {
        model_id: symbol.id.clone(),
        model_aliases: symbol.aliases.clone(),
        model_callable_id: model_callable_id
            .expect("an exact source model target must retain its callable family identity"),
        receiver_type_id: key.has_receiver.then(|| symbol.owner_id.clone()).flatten(),
        provenance: Arc::new(symbol.provenance.clone()),
        key,
    }
}

/// Select an authored override contract only for the one residual shape #2371
/// can discharge. The named `unresolved` boundary distinguishes that contract
/// residual from real target-limit or workspace-hierarchy truncation.
fn authored_residual_arm(answer: &DispatchSiteAnswer) -> Option<&super::dispatch::DispatchArm> {
    (matches!(
        answer.status,
        DispatchStatus::Unknown | DispatchStatus::Unproven
    ) && answer.call_site_count == 1
        && answer.arms.len() == 1
        && answer.arms[0]
            .unmaterialized_target
            .as_ref()
            .is_none_or(|target| !target.is_possible_runtime_target())
        && is_authored_override_residual(&answer.unnamed_boundaries))
    .then(|| &answer.arms[0])
}

fn authored_selector_proof_for_source_target(
    analyzer: &dyn IAnalyzer,
    answer: &DispatchSiteAnswer,
    source_target: &CodeUnit,
    key: &ModeledProcedureKey,
) -> Option<CallBindingSelectorProof> {
    let arm = authored_residual_arm(answer)?;
    if arm.target_unit.as_ref() != Some(source_target) {
        return None;
    }
    authored_summary_selector_proof(analyzer, key)
}

fn authored_selector_proof_for_external_target(
    analyzer: &dyn IAnalyzer,
    answer: &DispatchSiteAnswer,
    key: &ModeledProcedureKey,
) -> Option<CallBindingSelectorProof> {
    let target = authored_residual_arm(answer)?
        .unmaterialized_target
        .as_ref()?;
    authored_summary_selector_proof_for_target(analyzer, target, key)
}

/// Select the authored claim for the #3406 closed shape: the reviewed complete
/// summary was consumed at dispatch, so the answer is already resolved and
/// exhaustive with no residual arm. The selector still names the authored
/// claim that closed the target set, exactly like the residual-arm path; only
/// the point at which it was consumed differs.
fn closed_model_selector_proof_for_external_target(
    analyzer: &dyn IAnalyzer,
    answer: &DispatchSiteAnswer,
    key: &ModeledProcedureKey,
) -> Option<CallBindingSelectorProof> {
    if answer.status != DispatchStatus::Resolved
        || !answer.coverage.is_exhaustive()
        || answer.call_site_count != 1
        || !answer.unnamed_boundaries.is_empty()
    {
        return None;
    }
    let [arm] = answer.arms.as_slice() else {
        return None;
    };
    if arm.proof != DispatchProof::Proven || arm.completeness != DispatchCompleteness::Complete {
        return None;
    }
    let target = arm.unmaterialized_target.as_ref()?;
    authored_summary_selector_proof_for_target(analyzer, target, key)
}

fn authored_summary_selector_proof_for_target(
    analyzer: &dyn IAnalyzer,
    target: &UnmaterializedExternalTarget,
    key: &ModeledProcedureKey,
) -> Option<CallBindingSelectorProof> {
    if target.is_possible_runtime_target() || !unmaterialized_target_has_key(target, key) {
        return None;
    }
    authored_summary_selector_proof(analyzer, key)
}

/// Whether the resolver's canonical external identity is the same
/// `(language, owner, member, receiver, arity)` member that `key` names.
fn unmaterialized_target_has_key(
    target: &UnmaterializedExternalTarget,
    key: &ModeledProcedureKey,
) -> bool {
    target.language().semantic_pack_label() == key.language
        && target.owner_fqn() == key.owner
        && target.member() == key.member
        && target.has_receiver() == key.has_receiver
        && target.arity() == key.parameter_count
        && target.ruby_is_static == key.ruby_is_static
}

fn authored_summary_selector_proof(
    analyzer: &dyn IAnalyzer,
    key: &ModeledProcedureKey,
) -> Option<CallBindingSelectorProof> {
    let active = analyzer.active_semantic_models()?;
    let matched = crate::analyzer::semantic_model::procedure_summaries_with_workspace_domain(
        analyzer,
        &active,
        crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
        ProcedureSummaryMemberKey::new(
            &key.language,
            &key.owner,
            &key.member,
            key.has_receiver,
            key.parameter_count,
        )
        .with_ruby_member_domain(key.ruby_is_static)
        .with_ruby_workspace_source_path(key.ruby_workspace_source_path.as_deref()),
    );
    if matched.applicability
        != crate::analyzer::semantic_model::ProcedureSummaryApplicability::Complete
        || matched.disposition != SemanticModelMatchDisposition::Unique
    {
        return None;
    }
    let selected = matched.records.first()?;
    // This tier names the authored claim that closed an override set, so it
    // always needs `covers_overrides`, unlike `target_needs_override_claim`'s
    // admission question (#12846). A receiverless or exact closed arm needs no
    // claim; its dispatch closed itself, and the selector is `derived` from it.
    if selected.record.completeness != Completeness::Complete || !selected.record.covers_overrides {
        return None;
    }
    Some(CallBindingSelectorProof::authored_summary(
        selected.record.id.clone(),
        selected.record.model_id.clone(),
        selected.provenance(&active),
    ))
}

fn is_authored_override_residual(boundaries: &[DispatchBoundaryClass]) -> bool {
    boundaries == [DispatchBoundaryClass::Unresolved]
}

/// Declaration authority is independent of the external body's effects.
/// The oracle receipt already checked the exact Closed bound receiver. Match
/// its complete identity back to one active record; an ID alone is not a join.
fn resolver_declaration_selector(
    analyzer: &dyn IAnalyzer,
    answer: &DispatchSiteAnswer,
    key: &ModeledProcedureKey,
    record_id: &str,
    pack_digest: &str,
) -> bool {
    if key.language != "rust"
        || answer.status != DispatchStatus::Resolved
        || !answer.coverage.is_exhaustive()
        || answer.call_site_count != 1
        || answer.call_contexts.len() != 1
        || answer.semantic_unsupported.is_some()
        || answer.exceeded_limit.is_some()
        || !answer.unnamed_boundaries.is_empty()
    {
        return false;
    }
    let [arm] = answer.arms.as_slice() else {
        return false;
    };
    let Some(target) = arm.unmaterialized_target.as_ref() else {
        return false;
    };
    if arm.proof != DispatchProof::Proven
        || !target.resolver_closed_bound_receiver
        || target.unadmitted_receiver_deref
        || !target.receiver_adjustments.is_empty()
        || !unmaterialized_target_has_key(target, key)
    {
        return false;
    }
    let Some(active) = analyzer.active_semantic_models() else {
        return false;
    };
    let records = active.all_member_records_with_id(record_id);
    if let Some(open) = records.open_for_language("rust") {
        let _cause = crate::analyzer::semantic_model::SemanticModelOverlay::record_open_proof(
            open,
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolverDeclarationSelectorMember,
        );
        return false;
    }
    let records = records.rows.collect::<Vec<_>>();
    let [selected] = records.as_slice() else {
        return false;
    };
    // The member's provider owns the declaration row on the single-provider
    // path. A joined owner maps that contributor reference through the one
    // selected authority to its proven representative before reading the raw
    // fact; an unmapped or conflicted reference fails closed.
    let owners = active.all_type_records_named(&key.owner);
    if let Some(open) = owners.open_for_language("rust") {
        let _cause = crate::analyzer::semantic_model::SemanticModelOverlay::record_open_proof(
            open,
            brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolverDeclarationSelectorOwner,
        );
        return false;
    }
    let owners = owners
        .rows
        .filter(|owner| {
            owner.shard.manifest.semantic_sha256 == pack_digest && owner.record.name == key.owner
        })
        .collect::<Vec<_>>();
    let owner_fact = match owners.as_slice() {
        [owner] => owner.record.clone(),
        _ => {
            let Some(overlay) = analyzer.semantic_model_overlay_read().published() else {
                return false;
            };
            let provider = crate::analyzer::semantic_model::overlay::ModelProvider {
                pack_id: selected.shard.manifest.pack_id.clone(),
                pack_version: selected.shard.manifest.version.clone(),
                pack_digest: selected.shard.manifest.semantic_sha256.clone(),
            };
            let contributor = crate::analyzer::semantic_model::overlay::ModelSymbolRef {
                symbol_id: selected.record.owner.clone(),
                provider,
            };
            let selection = active.model_provider_selection();
            let cancellation = brokk_bifrost_core::CancellationToken::new();
            let Ok(crate::analyzer::semantic_model::overlay::ModelRefMapping::Mapped(mapped)) =
                overlay.model_canonical_ref(&contributor, &selection, &cancellation)
            else {
                return false;
            };
            let Some(symbol) = overlay
                .symbols_with_id(&mapped.symbol_id)
                .records
                .into_iter()
                .find(|symbol| {
                    symbol.owner_id.is_none()
                        && crate::analyzer::semantic_model::overlay::ModelProvider::from(
                            &symbol.provenance,
                        ) == mapped.provider
                })
            else {
                return false;
            };
            let Some(fact) =
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::owner_declaration(
                    &active, &symbol,
                )
            else {
                return false;
            };
            fact
        }
    };
    // Generic inherent impl conditions are not represented by today's pack.
    if !owner_fact.type_parameters.is_empty() {
        return false;
    }
    selected.shard.manifest.semantic_sha256 == pack_digest
        && selected.shard.manifest.language == key.language
        && selected.record.owner == owner_fact.id
        && selected.record.name == key.member
        && selected.record.implemented_trait.is_none()
        && selected.record.receiver.is_some() == key.has_receiver
        && selected
            .record
            .signature
            .as_ref()
            .is_some_and(|signature| signature.parameters.len() == key.parameter_count as usize)
}

fn resolver_proven_static_model_selector(answer: &DispatchSiteAnswer) -> bool {
    answer.status == DispatchStatus::Resolved
        && answer.coverage.is_exhaustive()
        && answer.unnamed_boundaries.is_empty()
        && matches!(
            answer.arms.as_slice(),
            [arm]
                if arm.proof == DispatchProof::Proven
                    && arm
                        .unmaterialized_target
                        .as_ref()
                        .is_some_and(|target| target.resolver_proves_static_call())
        )
}

/// Whether the oracle's answer for this one call site is closed on `arm`
/// alone: resolved, exhaustive, one proven arm that selects its whole target,
/// and nothing the oracle could not name.
fn answer_closed_on_arm(answer: &DispatchSiteAnswer, arm: &super::dispatch::DispatchArm) -> bool {
    answer.status == DispatchStatus::Resolved
        && answer.coverage.is_exhaustive()
        && answer.call_site_count == 1
        && answer.call_contexts.len() == 1
        && answer.semantic_unsupported.is_none()
        && answer.exceeded_limit.is_none()
        && answer.unnamed_boundaries.is_empty()
        && matches!(answer.arms.as_slice(), [only] if only.target_id == arm.target_id)
        && arm.proof == DispatchProof::Proven
        && selects_whole_target(arm.completeness, arm.boundary_reason)
}

/// A modeled external call whose dispatch answer is already closed on the one
/// external arm that the unique model binding was keyed from. The oracle can
/// close such an arm from resolver structure alone, for example a Rust
/// inherent method on one concrete nominal receiver, or a final JDK method
/// whose body is outside the workspace (#14297). The model binding then names the endpoint that dispatch
/// selected, so the selector is exact without a static-call claim and without
/// an authored override-coverage claim. The agreement is the arm's resolver
/// target carrying the same `(language, owner, member, receiver, arity)` as
/// the model key; neither the language nor receiver presence selects it.
fn model_bound_closed_external_selector(
    answer: &DispatchSiteAnswer,
    arm: &super::dispatch::DispatchArm,
    key: &ModeledProcedureKey,
) -> bool {
    answer_closed_on_arm(answer, arm)
        && arm.target_unit.is_none()
        && arm
            .unmaterialized_target
            .as_ref()
            .is_some_and(|target| unmaterialized_target_has_key(target, key))
}

/// A direct class call retains the class identity while the dispatch target
/// names its selected initializer. The complete initializer family has
/// already supplied the binding layout; this closes only the exact call row.
fn resolver_proven_python_constructor_selector(
    answer: &DispatchSiteAnswer,
    arm: &super::dispatch::DispatchArm,
    key: &ModeledProcedureKey,
) -> bool {
    if !answer_closed_on_arm(answer, arm)
        || key.language != Language::Python.config_label()
        || !key.has_receiver
        || key.member != "__init__"
    {
        return false;
    }
    let Some(identity) = arm.external_callee_identity.as_ref() else {
        return false;
    };
    let Some(target) = arm.unmaterialized_target.as_ref() else {
        return false;
    };
    identity.language() == Language::Python
        && target.language()
            == crate::analyzer::semantic::SemanticLanguage::Standard(Language::Python)
        && target.has_resolver_owned_call_shape()
        && target.has_receiver()
        && target.member() == key.member
        && target.owner_fqn() == key.owner
        && target.owner_fqn() == format!("{}.{}", identity.owner_fqn(), identity.member())
}

#[cfg(test)]
mod authored_override_residual_tests {
    use super::*;
    use super::{
        DispatchBoundaryClass, DispatchCompleteness, DispatchProof, DispatchSiteAnswer,
        DispatchStatus, authored_residual_arm, is_authored_override_residual,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12936: refusal evidence was retained for every call before the policy bound"
    )]
    fn refusal_subjects_stay_full_until_render() {
        let produce = |bound, invalid: usize, reverse, native_utf8| {
            let mut diagnostics = Vec::new();
            let mut offsets = (0..6).collect::<Vec<_>>();
            if reverse {
                offsets.reverse();
            }
            for offset in offsets {
                let source = CodeQuerySourceSpan {
                    path: if offset == 0 && invalid > 0 {
                        "aux.rs".into()
                    } else if offset < invalid {
                        format!("aux{offset}/foo:bar.rs")
                    } else {
                        "main.rs".into()
                    },
                    range: CodeQueryRange {
                        start_line: 1,
                        start_column: offset + 1,
                        end_line: 1,
                        end_column: offset + 2,
                    },
                    start_byte: offset,
                    end_byte: offset + 1,
                };
                let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: Incompleteness::Content,
                    related: vec![CodeQueryRelatedSource {
                        source: source.clone(),
                        label: "call-binding refusal: binding=CalleeUnresolved".into(),
                    }],
                    source: Some(source),
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: "rust",
                    message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "call_bindings did not establish complete coverage",
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                });
                push_refusal_subject(diagnostic, bound, native_utf8, &mut diagnostics);
            }
            super::super::merge_refused_sites(diagnostics)
        };
        let baseline = produce(None, 0, false, true);
        for invalid in [0, 2, 6] {
            for bound in [0, 2] {
                let diagnostics = produce(Some(bound), invalid, false, true);
                assert_eq!(diagnostics.len(), 1);
                assert!(diagnostics[0].source.is_some());
                assert_eq!(diagnostics[0].related.len(), 5);
                assert!(!diagnostics[0].has_non_utf8_refusal);
                let wire = serde_json::to_value(&diagnostics).unwrap();
                assert!(!wire.to_string().contains("bound_trimmed"));
                assert!(!wire.to_string().contains("omitted_related"));
                assert_eq!(
                    wire,
                    serde_json::to_value(produce(Some(bound), invalid, true, true)).unwrap()
                );
                assert_eq!(
                    code_query_completion(false, &diagnostics),
                    code_query_completion(false, &baseline)
                );
            }
        }
        let non_utf8 = produce(Some(2), 0, false, false);
        assert_eq!(non_utf8.len(), 1);
        assert!(non_utf8[0].source.is_none());
        assert!(non_utf8[0].related.is_empty());
        assert!(non_utf8[0].has_non_utf8_refusal);
        assert!(non_utf8[0].message.contains("CalleeUnresolved"));
        assert_eq!(
            code_query_completion(false, &non_utf8),
            code_query_completion(false, &baseline)
        );
    }

    #[test]
    #[hardwon(
        "#2738: unrelated dispatch boundaries could be mistaken for an exact selector residual"
    )]
    fn only_one_unresolved_boundary_is_the_contract_residual() {
        assert!(is_authored_override_residual(&[
            DispatchBoundaryClass::Unresolved
        ]));
        assert!(!is_authored_override_residual(&[]));
        assert!(!is_authored_override_residual(&[
            DispatchBoundaryClass::Truncated
        ]));
        assert!(!is_authored_override_residual(&[
            DispatchBoundaryClass::External
        ]));
        assert!(!is_authored_override_residual(&[
            DispatchBoundaryClass::Unresolved,
            DispatchBoundaryClass::Unresolved
        ]));
        assert!(!is_authored_override_residual(&[
            DispatchBoundaryClass::Unresolved,
            DispatchBoundaryClass::Truncated
        ]));
    }

    #[test]
    fn only_unknown_or_unproven_answers_can_carry_the_contract_residual() {
        let answer = |status: DispatchStatus| DispatchSiteAnswer {
            coverage_reasons: Vec::new(),
            outcome: status.label(),
            status,
            coverage: crate::analyzer::semantic::CandidateCoverage::Open,
            call_site_count: 1,
            semantic_unsupported: None,
            exceeded_limit: None,
            arms: Vec::new(),
            call_contexts: vec![super::super::dispatch::DispatchCallContext {
                call: None,
                proven_non_callable: false,
                residuals: Vec::new(),
                member_receiver_preparation: None,
                procedure_id: "test-procedure".to_owned(),
                caller: None,
                caller_is_exact: false,
                unnamed_boundaries: vec![DispatchBoundaryClass::Unresolved],
            }],
            unnamed_boundaries: vec![DispatchBoundaryClass::Unresolved],
            has_unnamed_external_import_boundary: false,
            has_consulted_import_gap: false,
            has_receiver_prefix_bound: false,
            has_operational_stop: false,
            callee_binding: None,
            residual_proven_external: false,
        };
        for status in [DispatchStatus::Unknown, DispatchStatus::Unproven] {
            let mut answer = answer(status);
            answer.arms.push(super::super::dispatch::DispatchArm {
                target_kind: None,
                call_context: 0,
                target_procedure: None,
                target_locator: None,
                boundary: None,
                execution_timing: crate::analyzer::semantic::ExecutionTiming::Unknown,
                target_id: "target".to_owned(),
                target_path: "target".to_owned(),
                target_unit: None,
                external_callee_identity: None,
                exact_external_target: None,
                unmaterialized_target: None,
                proof: DispatchProof::Proven,
                override_demoted: false,
                static_member: false,
                completeness: DispatchCompleteness::Partial,
                boundary_kind: Some(DispatchBoundaryClass::External),
                boundary_reason: None,
            });
            assert!(authored_residual_arm(&answer).is_some());
        }
        for status in [
            DispatchStatus::Resolved,
            DispatchStatus::Ambiguous,
            DispatchStatus::Unsupported,
            DispatchStatus::ExceededBudget,
            DispatchStatus::Cancelled,
        ] {
            assert!(authored_residual_arm(&answer(status)).is_none());
        }
    }
}

/// Derive a stable RQL signature identity from the model symbol identity and
/// its structured signature. The signature is serialized as structured data;
/// no display spelling or source-text parsing participates in this join.
fn model_signature_id(
    model_id: &str,
    signature: &crate::analyzer::semantic_model::Signature,
) -> String {
    let encoded = serde_json::to_vec(signature).expect("model signatures are serializable");
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.model_signature.v1");
    digest.push(model_id.as_bytes());
    digest.push(&encoded);
    digest.finish().to_string()
}

/// Identify the shared binding shape without attributing any signature's
/// argument or return types to the runtime slot.
fn model_common_layout_id(model_id: &str, positional_count: usize) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.model_layout.v1");
    digest.push(model_id.as_bytes());
    digest.push(
        &u64::try_from(positional_count)
            .expect("argument count fits u64")
            .to_be_bytes(),
    );
    digest.finish().to_string()
}

pub(super) const fn semantic_model_origin_label(origin: SemanticModelOriginKind) -> &'static str {
    match origin {
        SemanticModelOriginKind::WorkspaceSource => "workspace_source",
        SemanticModelOriginKind::ExactGeneratedOutput => "exact_generated_output",
        SemanticModelOriginKind::DependencySource => "dependency_source",
        SemanticModelOriginKind::DependencyBinary => "dependency_binary",
        SemanticModelOriginKind::PrebuiltApiIndex => "prebuilt_api_index",
        SemanticModelOriginKind::DeclarativeModel => "declarative_model",
    }
}

pub(super) const fn semantic_model_proof_label(proof: SemanticModelProof) -> &'static str {
    match proof {
        SemanticModelProof::AuthoredAnchor => "authored_anchor",
        SemanticModelProof::ExactArtifact => "exact_artifact",
        SemanticModelProof::PackFact => "pack_fact",
    }
}

#[cfg(test)]
thread_local! {
    static BINDING_ARGUMENT_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_binding_argument_lookups() -> usize {
    BINDING_ARGUMENT_LOOKUPS.with(|count| count.replace(0))
}

/// One row of one call site's binding report.
#[derive(Debug, Clone)]
pub(super) struct CallBindingValue {
    pub(super) site: CallBindingSiteValue,
    pub(super) index: usize,
    /// Index in the shape argument table, resolved once for the whole call.
    pub(super) argument_index: Option<u32>,
}

impl CallBindingValue {
    pub(super) fn row(&self) -> &CallBindingRow {
        &self.site.report.rows[self.index]
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.site.report.file
    }
}

/// Keep full UTF-8 evidence until the consumer renders its bounded report.
/// Query-local keys exist only in bounded executions, whose incomplete
/// selector units cannot publish. Pipeline row admission is separate from refusal-subject attribution. Native non-UTF-8 sites only
/// contribute a flag, never a count or a lossy source location.
fn push_refusal_subject(
    mut diagnostic: CodeQueryDiagnostic,
    _limit: Option<usize>,
    native_path_is_utf8: bool,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    if !native_path_is_utf8 {
        let reason = diagnostic.related.first().map(|site| site.label.clone());
        diagnostic.source = None;
        diagnostic.related.clear();
        diagnostic.has_non_utf8_refusal = true;
        if let Some(reason) = reason {
            diagnostic.message =
                brokk_bifrost_core::bounded_prose!("{}\n{reason}", diagnostic.message);
        }
    }
    diagnostics.push(diagnostic);
}

#[allow(clippy::too_many_arguments)]
pub(super) fn call_binding_expansions(
    analyzer: &dyn IAnalyzer,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    indexed: &mut IndexedDeclarations,
    bindings: &mut CallBindingCache,
    selected: Option<&std::sync::Arc<[crate::analyzer::Range]>>,
    occurrence_cache: &mut OccurrenceTraversalCache,
    environment_cache: &mut EnvironmentTraversalCache,
    identity_request: CallBindingIdentityRequest,
    shape: &CallShapeValue,
    cancellation: Option<&CancellationToken>,
    refusal_subject_limit: Option<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let file = shape.report.outcome.file.clone();
    let language = crate::analyzer::common::language_for_file(&file);
    if matches!(
        language,
        Language::Python | Language::JavaScript | Language::TypeScript
    ) {
        brokk_bifrost_analysis::analyzer::i_analyzer::record_unit_dependency_discovery_read(
            analyzer, language,
        );
    }
    let mut semantic = semantic;
    let program_point_id = identity_request
        .needs_program_point()
        .then(|| {
            semantic
                .as_deref_mut()
                .and_then(|semantic| {
                    semantic.call_site_identity_at_source(&file, shape.report.outcome.range)
                })
                .map(|(_, program_point)| program_point)
        })
        .flatten();
    let lookup = shape.report.outcome.callee_range.and_then(|range| {
        bindings.resolved_selected_call_target(analyzer, &file, range, selected, cancellation)
    });
    // The language resolver may independently certify one declaration and
    // application even when its inherited dispatch frontier remains open.
    // Bind that proof without promoting the dispatch answer.
    let binding_external_dispatch = lookup.as_ref().and_then(|lookup| {
        if lookup.structure_unavailable || lookup.truncated || lookup.unproven_link_unit {
            return None;
        }
        let proof = lookup.binding_external_call.as_ref()?;
        let identity = lookup.external_callee_identity.as_ref()?;
        if proof.canonical_callee() != format!("{}.{}", identity.owner_fqn(), identity.member()) {
            return None;
        }
        Some(crate::analyzer::usages::call_relations::ResolverOwnedExternalCallDispatch {
            implicit_receiver: proof.implicit_receiver,
            identity: identity.clone(),
            parameter_count: proof.parameter_count(),
            has_receiver: proof.has_receiver(),
            receiver_is_first_argument: proof.call_application()
                == crate::analyzer::usages::get_definition::CallApplicationKind::ExtensionArgument,
            selected_external_descriptor: proof.external_member_identity().cloned(),
            type_argument_bindings: proof.type_argument_bindings.clone(),
        })
    });
    let fixed_source = lookup.as_ref().and_then(|lookup| {
        (lookup.outcome.status == DefinitionLookupStatus::Resolved
            && !lookup.structure_unavailable
            && !lookup.truncated
            && !lookup.unproven_link_unit)
            .then(|| lookup.fixed_array_source.clone())
            .flatten()
    });
    let mut certified_shape = shape.clone();
    certified_shape.fixed_array_invocation = lookup.as_ref().and_then(|lookup| {
        (matches!(
            lookup.outcome.status,
            DefinitionLookupStatus::Resolved | DefinitionLookupStatus::UnresolvableImportBoundary
        ) && !lookup.structure_unavailable
            && !lookup.truncated
            && !lookup.unproven_link_unit)
            .then(|| lookup.exact_external_call.as_ref()?.fixed_array_invocation)
            .flatten()
    });
    let shape = &certified_shape;
    let workspace_declaration_lookup = lookup.as_ref().and_then(|lookup| {
        let definitions = &lookup.outcome.definitions;
        (lookup.outcome.status == DefinitionLookupStatus::Resolved
            && !lookup.structure_unavailable
            && !lookup.truncated
            && !lookup.unproven_link_unit
            && lookup.outcome.incomplete_evidence.is_none()
            && lookup.outcome.lexical_definition.is_none()
            && lookup.outcome.modeled_definitions.is_empty()
            && lookup.outcome.diagnostics.is_empty()
            && lookup.exact_external_call.is_none()
            && lookup.binding_external_call.is_none()
            && lookup
                .native_resolution
                .as_ref()
                .is_none_or(|native| matches!(native.completion, ResolutionCompletion::Complete)))
        .then(|| {
            definitions
                .first()
                .filter(|first| definitions.iter().all(|unit| unit == *first))
                .cloned()
        })
        .flatten()
    });
    let resolved = resolve_call_target(lookup);
    let mut native_resolution_gap = None;
    let mut incomplete_callee_diagnostics = None;
    let mut native_selected = false;
    let mut diagnostic_family = None;
    let mut diagnostic_terminal_decided = false;
    let mut lexical_candidate = None;
    let (mut target, mut declaration, mut signature_id, mut source_target) = match resolved {
        // The lexical binder is retained for the selected source-procedure
        // certificate below. Without that certificate it has no formal layout.
        ResolvedCallTarget::Lexical(definition) => {
            lexical_candidate = Some(definition);
            (CallBindingTarget::Unresolved, None, None, None)
        }
        ResolvedCallTarget::Unit(candidate) => {
            let native_incomplete = candidate.incomplete_native_diagnostics.is_some();
            native_resolution_gap = candidate.incomplete_native_diagnostics;
            let unit = candidate.unit;
            let source_target = unit.clone();
            let declaration = indexed.get(analyzer, &unit);
            // A class-shaped callee and its constructor formal owner are
            // intentionally different identities. Binding rows retain the
            // class as their resolved target, while signature selection joins
            // the constructor declaration that owns the formals.
            let owner = formal_owner_for_callee(analyzer, &unit);
            let signature_unit = owner.as_ref().map(|(owner, _)| owner).unwrap_or(&unit);
            let signature_declaration = indexed.get(analyzer, signature_unit);
            let selection = signature_declaration.as_ref().map(|declaration| {
                selected_signature(analyzer, declaration, shape.report.arguments.len())
            });
            let signature_id = selection
                .as_ref()
                .and_then(|selection| selection.signature_id.clone());
            let signature_ambiguous = selection
                .as_ref()
                .map(|selection| selection.ambiguous)
                .unwrap_or_else(|| {
                    signature_set_is_ambiguous(
                        analyzer,
                        signature_unit,
                        shape.report.arguments.len(),
                    )
                });
            let contract = selection.and_then(|selection| selection.receiver_contract);
            // A layout nobody recorded is stated, never defaulted to "no
            // parameters": an empty parameter list and an unread one are
            // different answers about the same callable.
            let layout = owner.as_ref().and_then(|(owner, _)| {
                bindings
                    .formal_layout(analyzer, owner, shape.report.arguments.len())
                    .map(|layout| {
                        crate::analyzer::semantic::call_binding::call_local_formal_layout(
                            layout,
                            fixed_source
                                .as_ref()
                                .filter(|(target, _)| target == owner)
                                .map(|(_, fixed)| *fixed),
                        )
                    })
            });
            let target = if signature_ambiguous {
                CallBindingTarget::Ambiguous
            } else {
                match (owner, layout) {
                    (Some((owner, constructor)), Some(layout)) => {
                        match receiver_binding(
                            analyzer,
                            shape,
                            &owner,
                            &layout,
                            contract,
                            constructor,
                            bindings,
                        ) {
                            // The receiver's own resolution failed in a language
                            // that binds it into the declared parameter list, so
                            // which slot the first actual reaches is exactly what
                            // is unknown. Refusing keeps a wrong formal index out
                            // of the relation.
                            None => CallBindingTarget::ReceiverBindingUnsupported { unit },
                            Some(receiver) => CallBindingTarget::Resolved {
                                unit,
                                layout,
                                receiver,
                            },
                        }
                    }
                    _ => CallBindingTarget::FormalsUnrecorded { unit },
                }
            };
            let target = match target {
                CallBindingTarget::Resolved {
                    unit,
                    layout,
                    receiver,
                } if native_incomplete => CallBindingTarget::ResolvedIncomplete {
                    unit,
                    layout,
                    receiver,
                },
                target => target,
            };
            (target, declaration, signature_id, Some(source_target))
        }
        ResolvedCallTarget::Incomplete { unit, lookup } => {
            incomplete_callee_diagnostics = Some(lookup);
            let declaration = unit.as_ref().and_then(|unit| indexed.get(analyzer, unit));
            (
                CallBindingTarget::Incomplete { unit: unit.clone() },
                declaration,
                None,
                unit,
            )
        }
        ResolvedCallTarget::Ambiguous => (CallBindingTarget::Ambiguous, None, None, None),
        ResolvedCallTarget::AmbiguousNative => {
            native_selected = true;
            (CallBindingTarget::Ambiguous, None, None, None)
        }
        ResolvedCallTarget::DiagnosticModelCandidates(family) => {
            native_selected = true;
            diagnostic_family = Some(family);
            (CallBindingTarget::Unresolved, None, None, None)
        }
        ResolvedCallTarget::UnresolvedNative => {
            native_selected = true;
            (CallBindingTarget::Unresolved, None, None, None)
        }
        ResolvedCallTarget::Unresolved => (CallBindingTarget::Unresolved, None, None, None),
    };

    let (dispatch_answer, dispatch_incompleteness) = semantic
        .as_deref_mut()
        .map(|semantic| semantic.dispatch_at_source_with_cause(&file, shape.report.outcome.range))
        .map_or((None, Incompleteness::Content), |(answer, cause)| {
            (Some(answer), cause)
        });
    let any_possible_runtime_target_arm = dispatch_answer.as_ref().is_some_and(|answer| {
        answer.arms.iter().any(|arm| {
            arm.unmaterialized_target
                .as_ref()
                .is_some_and(|target| target.is_possible_runtime_target())
        })
    });
    let mut selected_possible_runtime_target = any_possible_runtime_target_arm;
    let external_model_arm = dispatch_answer.as_ref().and_then(|answer| {
        (answer.arms.len() == 1
            && answer.arms[0].target_unit.is_none()
            && (answer.arms[0].unmaterialized_target.is_some()
                || answer.arms[0].exact_external_target.is_some()
                || (answer.arms[0].boundary_kind == Some(DispatchBoundaryClass::External)
                    && answer.arms[0]
                        .external_callee_identity
                        .as_ref()
                        .is_some_and(|identity| {
                            identity.language() == Language::Java
                                && identity.member() == "<init>"
                                && exact_java_constructor_shape(shape)
                        }))))
        .then(|| &answer.arms[0])
    });
    let resolver_owned_external_dispatch = matches!(
        shape.report.outcome.coverage,
        CallShapeCoverage::ExactMacroDerived | CallShapeCoverage::AdmittedCandidateMacro
    )
    .then(|| {
        bindings.resolved_external_call_dispatch(
            analyzer,
            &file,
            shape.report.outcome.range,
            cancellation,
        )
    })
    .flatten();
    if resolver_owned_external_dispatch.is_some() {
        // A source-level macro declaration is not the callable whose formal
        // layout the language's macro lowering selected. External semantic
        // model candidates likewise bind through their exact resolver-owned
        // identity rather than through an independently rendered target.
        target = CallBindingTarget::Unresolved;
        declaration = None;
        signature_id = None;
        source_target = None;
    }
    // A static member selected through its type has no dynamic receiver
    // dispatch: subclasses cannot replace the body `Owner.member` names.
    // The resolver's open-receiver evidence and the resulting incomplete
    // callee lookup therefore cannot weaken an otherwise exact dispatch
    // answer for this target. Rotate the policy-substrate lever when this
    // projection changes for unchanged inputs.
    let python_js_ts = matches!(
        crate::analyzer::common::language_for_file(&file),
        Language::Python | Language::JavaScript | Language::TypeScript
    );
    let dispatch_target_is_static = python_js_ts
        && source_target.is_some()
        && dispatch_answer.as_ref().is_some_and(|answer| {
            !answer.arms.is_empty() && answer.arms.iter().all(|arm| arm.static_member)
        });
    // Python lowering records the static property on the declaration, not on
    // the semantic procedure, so its call binding reads the target's own
    // modifier metadata. Only Python pays that read.
    let python_target_is_static = crate::analyzer::common::language_for_file(&file)
        == Language::Python
        && source_target.as_ref().is_some_and(|target| {
            let entries = analyzer.signature_metadata(target);
            !entries.is_empty()
                && entries.iter().all(|metadata| {
                    metadata.callable_modifiers_recorded() && metadata.callable_is_static()
                })
        });
    let selected_target_is_static = dispatch_target_is_static || python_target_is_static;
    // An exact macro-derived call whose resolver-owned external dispatch
    // proves one target is decided by that proof, not by the generic callee
    // lookup. The lookup may still be Incomplete for the same call; its
    // diagnostics stay attached below as information and no longer withhold
    // the proven binding. Every other shape keeps the Incomplete gate.
    let incomplete_lookup_withholds_binding = incomplete_callee_diagnostics.is_some()
        && resolver_owned_external_dispatch.is_none()
        && binding_external_dispatch.is_none();
    let has_semantic = dispatch_answer.is_some();
    let mut dispatch =
        dispatch_answer
            .as_ref()
            .map_or_else(CallBindingDispatch::unavailable, |answer| {
                // A unique incomplete selected-native source candidate is
                // still safe for candidate-local dispatch evidence. Its
                // original navigation gap remains attached to this row and
                // keeps the result incomplete.
                CallBindingDispatch::from_answer(answer, source_target.as_ref(), None, None)
            });
    if incomplete_callee_diagnostics.is_some() && !selected_target_is_static {
        dispatch.keep_open_for_receiver_evidence();
    }
    // Solve type flow only for a proof that can be used. An incomplete callee
    // lookup withholds the binding unless a receiver proof closes the dispatch
    // answer, so when the answer cannot accept a proof nothing below reads the
    // assessment. Rotate the policy-substrate lever when this gate changes: a
    // skipped solve also skips its diagnostics.
    let receiver_assessment = if crate::analyzer::common::language_for_file(&file)
        == Language::Python
        && shape.report.outcome.receiver_range.is_some()
        && (!incomplete_lookup_withholds_binding
            || dispatch_answer
                .as_ref()
                .is_some_and(dispatch_accepts_receiver_proof))
    {
        semantic
            .as_mut()
            .map(|semantic| {
                semantic.receiver_dispatch_assessment(&file, shape.report.outcome.range)
            })
            .unwrap_or(super::type_flow::ReceiverDispatchAssessment::NotApplicable)
    } else {
        super::type_flow::ReceiverDispatchAssessment::NotApplicable
    };
    let receiver_proof = match &receiver_assessment {
        super::type_flow::ReceiverDispatchAssessment::Closed(proof) => Some(proof),
        super::type_flow::ReceiverDispatchAssessment::NotApplicable
        | super::type_flow::ReceiverDispatchAssessment::Open => None,
    };
    let mut model_id = None;
    let mut model_aliases = Vec::new();
    let mut model_callable_id = None;
    let mut formal_layout_id = None;
    let mut pack_id = None;
    let mut receiver_type_id = None;
    let mut semantic_target_id = source_target
        .as_ref()
        .and_then(|_| dispatch.target_id.clone());
    let mut target_origin = source_target.as_ref().map(|_| "source");
    let mut semantic_model_provenance = None;
    let mut modeled_key = None;
    let mut model_static_selector_proven = false;
    let mut declaration_selector_proven = false;
    let mut python_constructor_selector_proven = false;
    let mut model_layout_compatible = false;
    let mut source_procedure_layout_proven = false;
    let mut model_fixed_array_invocation = shape.fixed_array_invocation;
    let mut model_conversion_context: Option<(
        String,
        String,
        crate::analyzer::semantic_model::Signature,
    )> = None;
    // A unique model record can describe the source resolver's declaration
    // even when runtime dispatch remains open. Keep those two facts separate:
    // model provenance never upgrades the dispatch proof below.
    if let Some(source_target) = source_target.as_ref() {
        match model_provenance_for_source_target(analyzer, source_target) {
            SourceTargetModelProvenance::Absent => {}
            SourceTargetModelProvenance::Exact {
                model_id: resolved_model_id,
                model_aliases: resolved_model_aliases,
                model_callable_id: resolved_model_callable_id,
                receiver_type_id: resolved_receiver_type_id,
                provenance,
                key,
            } => {
                model_id = Some(resolved_model_id.clone());
                model_aliases = resolved_model_aliases;
                model_callable_id = Some(resolved_model_callable_id);
                pack_id = Some(provenance.pack_id.clone());
                receiver_type_id = resolved_receiver_type_id;
                semantic_model_provenance = Some(provenance);
                modeled_key = Some(key);
            }
            SourceTargetModelProvenance::Incomplete {
                model_id: incomplete_model_id,
                provenance,
            } => {
                model_id = incomplete_model_id;
                pack_id = provenance.as_ref().map(|value| value.pack_id.clone());
                semantic_model_provenance = provenance;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_file(&file),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                    incompleteness: Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: crate::analyzer::common::language_for_file(&file).config_label(),
                    message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("call_bindings found incomplete or conflicting semantic-model provenance for an exact source target"),
                exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
                }));
            }
        }
    }
    // A selected native lookup can still bind an external semantic-pack
    // declaration when the same native call relation published its exact
    // owner/member identity and call shape. A materialized declaration carries
    // its exact target; an unmaterialized declaration must retain the exact
    // resolver-owned call shape and match that identity. A direct Python class
    // call keeps the class identity while the selected initializer supplies
    // its formals. A Java constructor with incomplete applicability can use its
    // exact AST shape to find formals. Neither upgrades the independent
    // dispatch completeness
    // answer.
    let native_external_model_arm = native_selected
        && external_model_arm.is_some_and(|arm| {
            arm.target_unit.is_none()
                && arm.boundary_kind == Some(DispatchBoundaryClass::External)
                && arm
                    .external_callee_identity
                    .as_ref()
                    .is_some_and(|identity| {
                        crate::analyzer::languages::calls_external_declarations_of(
                            crate::analyzer::common::language_for_file(&file),
                            identity.language(),
                        ) && (arm.exact_external_target.is_some()
                            || arm.unmaterialized_target.as_ref().is_some_and(|target| {
                                let exact_callee = target.owner_fqn() == identity.owner_fqn()
                                    && target.member() == identity.member();
                                let python_constructor = identity.language() == Language::Python
                                    && target.language()
                                        == crate::analyzer::semantic::SemanticLanguage::Standard(
                                            Language::Python,
                                        )
                                    && target.has_receiver()
                                    && target.member() == "__init__"
                                    && target.owner_fqn()
                                        == format!(
                                            "{}.{}",
                                            identity.owner_fqn(),
                                            identity.member()
                                        );
                                target.has_resolver_owned_call_shape()
                                    && target.language()
                                        == crate::analyzer::semantic::SemanticLanguage::Standard(
                                            identity.language(),
                                        )
                                    && (exact_callee || python_constructor)
                            })
                            || (identity.member() == "<init>"
                                && exact_java_constructor_shape(shape)))
                    })
        });
    let receiver_proof_model = receiver_proof.is_some_and(|proof| {
        !proof.targets.is_empty()
            && proof.targets.iter().all(|(class, declaration)| {
                matches!(class, ClassIdentity::External { .. })
                    && matches!(declaration, MemberDeclaration::External(_))
            })
    });
    let receiver_proof_model_bindings = receiver_proof
        .filter(|_| receiver_proof_model)
        .and_then(|proof| model_call_bindings_for_receiver_proof(analyzer, proof, shape));
    // Navigation may leave a multi-target callee incomplete even though exact
    // receiver evidence identifies every runtime member. Use those formals only
    // after reconciling every dispatch arm with the receiver declarations and
    // checking the model signatures. The lookup diagnostics remain attached.
    let incomplete_lookup_withholds_binding = incomplete_lookup_withholds_binding
        && !(receiver_proof_model_bindings.is_some()
            && receiver_proof.is_some_and(|proof| {
                dispatch_answer.as_ref().is_some_and(|answer| {
                    receiver_proven_arms(analyzer, answer, proof, source_target.as_ref(), None)
                        .is_some()
                })
            }));
    let receiver_proof_target_id = external_model_arm
        .map(|arm| arm.target_id.as_str())
        .or_else(|| {
            receiver_proof_model
                .then(|| {
                    let proof = receiver_proof.as_ref()?;
                    let [(_, MemberDeclaration::External(declaration))] = proof.targets.as_slice()
                    else {
                        return None;
                    };
                    let [symbol_id] = declaration.symbol_ids() else {
                        return None;
                    };
                    Some(symbol_id.as_ref())
                })
                .flatten()
        });
    let resolved_model_call_binding = if diagnostic_family.is_some() {
        // Native already decided the invocation. Diagnostic fitting below must
        // never enter legacy model signature selection, even speculatively.
        None
    } else if receiver_proof_model {
        Some(
            receiver_proof_model_bindings
                .as_ref()
                .and_then(|bindings| bindings.first())
                .cloned()
                .unwrap_or(ModelCallBinding::Unavailable),
        )
    } else {
        binding_external_dispatch
            .as_ref()
            .map(|target| {
                model_call_binding_for_external_dispatch(analyzer, target, shape, bindings)
            })
            .or_else(|| {
                external_model_arm.map(|arm| model_call_binding(analyzer, arm, shape, bindings))
            })
            .or_else(|| {
                resolver_owned_external_dispatch.as_ref().map(|target| {
                    model_call_binding_for_external_dispatch(analyzer, target, shape, bindings)
                })
            })
    };
    if source_target.is_none()
        && !incomplete_lookup_withholds_binding
        && (!native_selected
            || native_external_model_arm
            || receiver_proof_model
            || resolver_owned_external_dispatch.is_some()
            || binding_external_dispatch.is_some())
        && let Some(model_binding) = resolved_model_call_binding
    {
        if !receiver_proof_model
            && binding_external_dispatch.is_none()
            && let Some(arm) = external_model_arm
        {
            selected_possible_runtime_target = arm
                .unmaterialized_target
                .as_ref()
                .is_some_and(|target| target.is_possible_runtime_target());
        }
        match model_binding {
            ModelCallBinding::Unique {
                python_constructor,
                fixed_array_invocation,
                layout,
                receiver,
                key,
                model_id: resolved_model_id,
                model_callable_id: resolved_model_callable_id,
                pack_id: resolved_pack_id,
                receiver_type_id: resolved_receiver_type_id,
                signature_id: resolved_signature_id,
                signature: resolved_signature,
                semantic_model_provenance: resolved_provenance,
                model_aliases: resolved_model_aliases,
                possible_family,
            } => {
                if possible_family {
                    diagnostics.push(possible_family_binding_diagnostic(&file));
                }
                declaration_selector_proven = !possible_family
                    && dispatch_answer.as_ref().is_some_and(|answer| {
                        resolver_declaration_selector(
                            analyzer,
                            answer,
                            &key,
                            &resolved_model_id,
                            &resolved_provenance.pack_digest,
                        )
                    });
                model_static_selector_proven = resolver_owned_external_dispatch.is_some()
                    || dispatch_answer
                        .as_ref()
                        .is_some_and(resolver_proven_static_model_selector);
                if resolver_owned_external_dispatch.is_some() {
                    dispatch =
                        CallBindingDispatch::from_resolver_owned_external(&resolved_model_id);
                }
                if python_constructor
                    && let (Some(answer), Some(arm)) =
                        (dispatch_answer.as_ref(), external_model_arm)
                    && resolver_proven_python_constructor_selector(answer, arm, &key)
                {
                    dispatch = CallBindingDispatch::from_answer(
                        answer,
                        source_target.as_ref(),
                        Some(&arm.target_id),
                        None,
                    );
                    python_constructor_selector_proven = true;
                }
                // The binding above was keyed from the dispatch arm itself, so
                // a closed one-arm answer names the same endpoint the model
                // record binds. Keep that arm's own proof instead of the
                // id-less dispatch built before the model was known. When a
                // complete override-covering summary exists, the authored
                // selector below names that claim, so it is not reattributed.
                if !python_constructor
                    && !receiver_proof_model
                    && resolver_owned_external_dispatch.is_none()
                    && let (Some(answer), Some(arm)) =
                        (dispatch_answer.as_ref(), external_model_arm)
                    && model_bound_closed_external_selector(answer, arm, &key)
                    && closed_model_selector_proof_for_external_target(analyzer, answer, &key)
                        .is_none()
                {
                    dispatch =
                        CallBindingDispatch::from_answer(answer, None, Some(&arm.target_id), None);
                }
                target = CallBindingTarget::ResolvedExternal { layout, receiver };
                model_fixed_array_invocation = fixed_array_invocation.filter(|_| !possible_family);
                model_callable_id = Some(resolved_model_callable_id);
                formal_layout_id = signature_id.clone();
                model_conversion_context = Some((
                    resolved_model_id.clone(),
                    resolved_signature_id.clone(),
                    *resolved_signature,
                ));
                model_id = Some(resolved_model_id.clone());
                model_aliases = resolved_model_aliases;
                signature_id = Some(resolved_signature_id);
                pack_id = Some(resolved_pack_id);
                receiver_type_id = resolved_receiver_type_id;
                semantic_target_id = if resolver_owned_external_dispatch.is_some() {
                    Some(resolved_model_id.clone())
                } else {
                    receiver_proof_target_id.map(str::to_owned)
                };
                target_origin = Some("semantic_model");
                semantic_model_provenance = Some(resolved_provenance);
                modeled_key = Some(*key);
            }
            ModelCallBinding::ConversionUnavailable {
                model_id: incomplete_model_id,
                pack_id: incomplete_pack_id,
                reason,
                semantic_model_provenance: incomplete_provenance,
            } => {
                target = CallBindingTarget::Unresolved;
                model_id = incomplete_model_id;
                pack_id = incomplete_pack_id;
                target_origin = incomplete_provenance.as_ref().map(|_| "semantic_model");
                semantic_model_provenance = incomplete_provenance;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::single_file(&file),
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: crate::analyzer::common::language_for_file(&file).config_label(),
                    message: brokk_bifrost_core::bounded_prose!(
                        "call_bindings model signature conversion is unavailable: {reason:?}"
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
            ModelCallBinding::CompatibleLayout {
                layout,
                receiver,
                key,
                model_callable_id: resolved_model_callable_id,
                formal_layout_id: resolved_formal_layout_id,
                pack_id: resolved_pack_id,
                receiver_type_id: resolved_receiver_type_id,
                possible_family,
                runtime_slot_unpassed,
            } => {
                if possible_family {
                    diagnostics.push(possible_family_binding_diagnostic(&file));
                }
                if runtime_slot_unpassed {
                    let mut diagnostic = possible_family_binding_diagnostic(&file);
                    diagnostic.message = brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                        "call_bindings runtime slot does not certify unpassed formals or defaults",
                    );
                    diagnostics.push(diagnostic);
                }
                model_static_selector_proven = dispatch_answer
                    .as_ref()
                    .is_some_and(resolver_proven_static_model_selector);
                model_layout_compatible = true;
                target = CallBindingTarget::ResolvedExternal { layout, receiver };
                model_callable_id = Some(resolved_model_callable_id);
                formal_layout_id = Some(resolved_formal_layout_id);
                pack_id = Some(resolved_pack_id);
                receiver_type_id = resolved_receiver_type_id;
                semantic_target_id = receiver_proof_target_id.map(str::to_owned);
                target_origin = Some("semantic_model");
                modeled_key = Some(*key);
            }
            ModelCallBinding::Conflict => {
                target = CallBindingTarget::Ambiguous;
            }
            ModelCallBinding::Incomplete {
                model_id: incomplete_model_id,
                pack_id: incomplete_pack_id,
                reason,
                semantic_model_provenance: incomplete_provenance,
            } => {
                target = CallBindingTarget::Unresolved;
                model_id = incomplete_model_id;
                pack_id = incomplete_pack_id;
                target_origin = incomplete_provenance.as_ref().map(|_| "semantic_model");
                semantic_model_provenance = incomplete_provenance;
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::single_file(&file),
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: crate::analyzer::common::language_for_file(&file).config_label(),
                    message: brokk_bifrost_core::bounded_prose!(
                        "call_bindings semantic model callable is incomplete: {reason:?}"
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
            ModelCallBinding::Empty | ModelCallBinding::Unavailable => {
                target = if resolver_owned_external_dispatch.is_some() {
                    semantic_target_id = dispatch_answer.as_ref().and_then(|answer| {
                        (answer.arms.len() == 1).then(|| answer.arms[0].target_id.clone())
                    });
                    CallBindingTarget::FormalsUnrecordedExternal
                } else {
                    CallBindingTarget::Unresolved
                };
            }
        }
    }

    // An exact external callee whose formals the language itself defines,
    // such as a trait item of a built-in Rust derive (#11325), binds through
    // that intrinsic signature when no model recorded the callee.
    if matches!(target, CallBindingTarget::Unresolved)
        && source_target.is_none()
        && model_id.is_none()
        && diagnostic_family.is_none()
        && !incomplete_lookup_withholds_binding
        && let Some(answer) = dispatch_answer.as_ref()
        && let [arm] = answer.arms.as_slice()
        && arm.target_unit.is_none()
        && let Some(identity) = arm.external_callee_identity.as_ref()
        && let Some(signature) = crate::analyzer::languages::language_support(identity.language())
            .and_then(|support| support.intrinsic_external_signature(identity))
    {
        selected_possible_runtime_target = arm
            .unmaterialized_target
            .as_ref()
            .is_some_and(|target| target.is_possible_runtime_target());
        let written_receiver = shape.report.outcome.call_kind != CallKind::Function
            && shape.report.outcome.receiver_range.is_some();
        // A path call (`Clone::clone(&value)`) writes the receiver as its
        // first positional argument; a method call writes it before the dot.
        let path_receiver =
            signature.receiver && shape.report.outcome.call_kind == CallKind::Function;
        let mut slots = Vec::with_capacity(signature.parameters + usize::from(path_receiver));
        if path_receiver {
            slots.push(FormalParameterSlot {
                names: vec!["self".to_owned()],
                declaration_range: shape.report.outcome.range,
                receiver: true,
                variadic: None,
                passing_mode: FormalParameterPassingMode::PositionalOnly,
                default_range: None,
            });
        }
        slots.extend((0..signature.parameters).map(|_| FormalParameterSlot {
            names: Vec::new(),
            // An intrinsic signature has no source parameter range; the
            // call range keeps any row addressable, as for model records.
            declaration_range: shape.report.outcome.range,
            receiver: false,
            variadic: None,
            passing_mode: FormalParameterPassingMode::PositionalOnly,
            default_range: None,
        }));
        target = CallBindingTarget::ResolvedExternal {
            layout: FormalParameterLayout {
                slots,
                python_binding: None,
            },
            receiver: if path_receiver {
                CallReceiverBinding::FirstPositionalActual
            } else {
                model_receiver_binding(signature.receiver && written_receiver, false, false, shape)
            },
        };
        let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.intrinsic_signature.v1");
        digest.push(identity.language().config_label().as_bytes());
        digest.push(identity.owner_fqn().as_bytes());
        digest.push(identity.member().as_bytes());
        let id = digest.finish().to_string();
        signature_id = Some(id.clone());
        formal_layout_id = Some(id);
        semantic_target_id = Some(arm.target_id.clone());
        target_origin = Some("language_intrinsic");
        // The signature belongs to this one arm, so the arm's own proof is the
        // dispatch answer, as for a model bound to a closed external arm.
        dispatch = CallBindingDispatch::from_answer(answer, None, Some(&arm.target_id), None);
        // The external body stays unavailable, so the arm is partial for flow;
        // the resolver still proves this one static callee, as it does for a
        // model-bound external call.
        model_static_selector_proven = resolver_proven_static_model_selector(answer);
    }
    if model_callable_id.is_none() {
        model_callable_id = model_id.clone();
    }
    if let Some(family) = diagnostic_family.as_ref() {
        use crate::analyzer::semantic_model::overlay::{
            SemanticModelArgumentBinding, bind_semantic_model_arguments,
            semantic_model_callable_family_id,
        };
        let application = structured_model_application(shape);
        // This binder reads only parameter positions/names/defaults/variadic
        // shape. It reads neither types nor conversions and does no lookup.
        let fits = family
            .candidates
            .iter()
            .filter(|candidate| {
                candidate
                    .declaration
                    .structured_signature
                    .as_ref()
                    .is_some_and(|signature| {
                        matches!(
                            bind_semantic_model_arguments(signature, &application),
                            SemanticModelArgumentBinding::Exact { .. }
                        )
                    })
            })
            .collect::<Vec<_>>();
        let identityless_fits = family
            .identityless_shapes
            .iter()
            .filter(|signature| {
                application.written().is_some_and(|(count, names, spread)| {
                    names.is_empty()
                        && !spread
                        && (count == signature.parameter_count
                            || (signature.variadic
                                && count >= signature.parameter_count.saturating_sub(1)))
                })
            })
            .count();
        let mut terminal = None;
        match (fits.as_slice(), identityless_fits) {
            ([candidate], 0) => {
                let symbol = &candidate.declaration;
                let signature = symbol
                    .structured_signature
                    .as_ref()
                    .expect("shape fit has signature");
                let id = model_signature_id(&symbol.id, signature);
                target = CallBindingTarget::ResolvedExternal {
                    layout: model_formal_layout(signature, shape),
                    receiver: model_receiver_binding(!symbol.is_static, false, false, shape),
                };
                signature_id = Some(id.clone());
                formal_layout_id = Some(id.clone());
                model_conversion_context = Some((symbol.id.clone(), id, signature.clone()));
                model_id = Some(symbol.id.clone());
                model_callable_id = semantic_model_callable_family_id(
                    &family
                        .candidates
                        .iter()
                        .map(|c| &c.declaration)
                        .collect::<Vec<_>>(),
                );
                pack_id = Some(symbol.provenance.pack_id.clone());
                target_origin = Some("semantic_model");
                semantic_model_provenance = Some(Arc::new(symbol.provenance.clone()));
                // This fitted diagnostic record supplies no executable identity.
                semantic_target_id = None;
            }
            ([], 0) => {
                terminal = Some(brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "call_bindings semantic model callable is incomplete: ApplicationMismatch",
                ))
            }
            _ => {
                terminal = Some(brokk_bifrost_core::bounded_prose!(
                    "call_bindings model signature conversion is unavailable: {}",
                    match family.outcome {
                        Some(NativeInvocationOutcome::Ambiguous) => "AmbiguousBinding",
                        Some(NativeInvocationOutcome::NoApplicable) => "SignatureApplicability",
                        Some(NativeInvocationOutcome::Unproven(_)) | None =>
                            "SignatureApplicability",
                    }
                ))
            }
        }
        if let Some(message) = terminal {
            diagnostic_terminal_decided = matches!(
                family.outcome,
                Some(NativeInvocationOutcome::NoApplicable | NativeInvocationOutcome::Ambiguous)
            );
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_file(&file),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                impact: if diagnostic_terminal_decided {
                    CodeQueryDiagnosticImpact::Advisory
                } else {
                    CodeQueryDiagnosticImpact::Incomplete
                },
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(&file).config_label(),
                message,
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
        }
        if matches!(
            family.outcome,
            Some(NativeInvocationOutcome::Unproven(_)) | None
        ) {
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_file(&file),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(&file).config_label(),
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "call_bindings native invocation has open content evidence",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }));
        }
    }
    if let (Some(binding), Some(answer), Some(semantic)) =
        (lexical_candidate, dispatch_answer.as_ref(), semantic)
        && !incomplete_lookup_withholds_binding
        && resolver_owned_external_dispatch.is_none()
        && let Some(evidence) =
            source_callable_evidence(analyzer, bindings, semantic, shape, answer, binding)
    {
        let layout = evidence.layout.clone();
        {
            let language = crate::analyzer::common::language_for_file(&file);
            let application_proven = match layout.application {
                SourceCallableApplication::NoReceiver => {
                    matches!(language, Language::Rust | Language::Go)
                        && shape.report.outcome.receiver_range.is_none()
                }
                SourceCallableApplication::JsArrow
                | SourceCallableApplication::JsOrdinaryFunction
                    if matches!(language, Language::JavaScript | Language::TypeScript) =>
                {
                    shape.report.outcome.receiver_range.is_none()
                                // A complete selected procedure with no
                                // captured environment has no lexical-this or
                                // other capture application to transport.
                                && evidence.target.handle.semantics().captures().is_empty()
                                && shape
                                    .report
                                    .arguments
                                    .iter()
                                    .all(|arg| arg.name.is_none() && !arg.spread)
                                && matches!(
                                    semantic.selected_source_callable_argument_ordinals(
                                        &file,
                                        shape.report.outcome.range,
                                        &evidence.call,
                                        &evidence.target_key,
                                        evidence.target.handle.semantics().locator(),
                                        shape.report.arguments.len(),
                                    ),
                                    SourceCallableResult::Found(ordinals)
                                        if ordinals.iter().enumerate().all(|(index, ordinal)| {
                                            *ordinal == index
                                                && layout.layout.slots.get(*ordinal).is_some()
                                        })
                                )
                }
                // Other language/application pairings have no
                // selected source-callable contract in this reader.
                SourceCallableApplication::JsOrdinaryFunction
                | SourceCallableApplication::JsArrow => false,
            };
            if application_proven {
                debug_assert_eq!(
                    answer.call_contexts[evidence.call_context].call.as_ref(),
                    Some(&evidence.call_key),
                );
                target = CallBindingTarget::ResolvedSourceProcedure {
                    layout: layout.layout,
                    receiver: CallReceiverBinding::Absent,
                };
                dispatch = CallBindingDispatch::from_answer(
                    answer,
                    None,
                    None,
                    Some((
                        &evidence.target_key,
                        evidence.target.handle.semantics().locator(),
                    )),
                );
                semantic_target_id = dispatch.target_id.clone();
                target_origin = Some("source");
                source_procedure_layout_proven = true;
            }
        }
    }
    if formal_layout_id.is_none() {
        formal_layout_id = signature_id.clone();
    }
    if !incomplete_lookup_withholds_binding && let Some(answer) = dispatch_answer.as_ref() {
        match &receiver_assessment {
            super::type_flow::ReceiverDispatchAssessment::Open => {
                // A qualified external class construction has a syntactic
                // receiver (algorithms in algorithms.ARC4(...)), but that
                // module qualifier is not a runtime object receiver whose
                // dynamic members can replace the selected class. The
                // constructor proof already checked the class's complete
                // initializer and surface; do not let open type-flow evidence
                // for the module qualifier erase that independent proof.
                if !python_constructor_selector_proven && !selected_target_is_static {
                    dispatch.keep_open_for_receiver_evidence();
                }
            }
            super::type_flow::ReceiverDispatchAssessment::Closed(proof)
                if receiver_proof_can_close_dispatch(answer, proof) =>
            {
                let exact_arms = receiver_proven_arms(
                    analyzer,
                    answer,
                    proof,
                    source_target.as_ref(),
                    semantic_target_id.as_deref(),
                );
                let target_ids = exact_arms.and_then(|arms| {
                    if !arms.is_empty() {
                        Some(
                            arms.iter()
                                .map(|arm| arm.target_id.clone())
                                .collect::<Vec<_>>(),
                        )
                    } else {
                        receiver_proof_model_bindings.as_ref().map(|bindings| {
                            bindings
                                .iter()
                                .filter_map(|binding| match binding {
                                    ModelCallBinding::Unique { model_id, .. } => {
                                        Some(model_id.clone())
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<_>>()
                        })
                    }
                });
                if let Some(target_ids) = target_ids.filter(|targets| !targets.is_empty()) {
                    dispatch = CallBindingDispatch::from_receiver_proof_targets(&target_ids);
                    if semantic_target_id.is_none() && target_ids.len() == 1 {
                        semantic_target_id = target_ids.first().cloned();
                    }
                } else if !selected_target_is_static {
                    dispatch.keep_open_for_receiver_evidence();
                }
            }
            super::type_flow::ReceiverDispatchAssessment::NotApplicable
            | super::type_flow::ReceiverDispatchAssessment::Closed(_) => {}
        }
    }
    let receiver_owner_applicable = crate::analyzer::common::language_for_file(&file)
        == Language::Go
        || !matches!(
            &target,
            CallBindingTarget::Resolved {
                receiver: CallReceiverBinding::Absent,
                ..
            } | CallBindingTarget::ResolvedExternal {
                receiver: CallReceiverBinding::Absent,
                ..
            } | CallBindingTarget::ResolvedIncomplete {
                receiver: CallReceiverBinding::Absent,
                ..
            } | CallBindingTarget::ResolvedSourceProcedure {
                receiver: CallReceiverBinding::Absent,
                ..
            }
        );
    // Dispatch can retain a syntactic external arm without establishing the
    // callee declaration; an unmaterialized canonical name is such an arm.
    // Keep the binding open only when no arm identifies a callee by a
    // declaration, an exact external target, a resolver-owned identity or an
    // exact local source procedure such as a closure (#12823).
    if matches!(target, CallBindingTarget::Unresolved)
        && source_target.is_none()
        && model_id.is_none()
        && dispatch_answer.as_ref().is_some_and(|answer| {
            answer.arms.iter().all(|arm| {
                arm.target_unit.is_none()
                    && arm.exact_external_target.is_none()
                    && arm.external_callee_identity.is_none()
                    && arm.target_procedure.is_none()
            })
        })
        && dispatch.status == DispatchStatus::Resolved
    {
        dispatch.status = DispatchStatus::Unproven;
        dispatch.coverage_status = crate::analyzer::semantic::CandidateCoverage::Open;
    }
    let target_is_resolved_source = matches!(target, CallBindingTarget::Resolved { .. });
    let mut report = call_binding_report(analyzer, &file, &shape.report, target, cancellation);
    if let Some(original_gap) = native_resolution_gap.as_ref() {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::single_file(&file),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: original_gap.incompleteness(),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(&file).config_label(),
            message: incomplete_lookup_diagnostic_message(
                "native Java or Go call-target binding retained one source candidate with an incomplete selected frontier; original diagnostics: ", &original_gap.diagnostics
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    if let Some(original_reasons) = incomplete_callee_diagnostics.as_ref() {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::single_file(&file),
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: original_reasons.incompleteness(),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(&file).config_label(),
            message: incomplete_lookup_diagnostic_message(
                "call_bindings retained an incomplete callee lookup; original diagnostics: ",
                &original_reasons.diagnostics,
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
    // The initial producer consumes exact source signatures. Model signature
    // substitution must not lend a different signature's proof to these rows.
    let conversion_signature = signature_id.as_deref();
    let model_conversion_signature =
        model_conversion_context
            .as_ref()
            .map(|(target, signature_id, signature)| {
                (target.as_str(), signature_id.as_str(), signature)
            });
    // An incomplete native candidate still has an exact source signature, so
    // conversion facts may describe each actual/formal pair. The incomplete
    // binding coverage and open dispatch remain separate and are not promoted
    // by those pair-local proofs.
    report.fixed_array_invocation = if report.coverage == CallBindingCoverage::Exhaustive {
        match report.target.as_ref() {
            Some(target) => fixed_source
                .as_ref()
                .filter(|(selected, _)| selected == target)
                .map(|(_, fixed)| *fixed),
            None => model_fixed_array_invocation,
        }
    } else {
        None
    };
    bindings.populate_conversions(
        analyzer,
        &mut report,
        conversion_signature,
        model_conversion_signature,
    );
    let (binding_ids, path_identities) = match identity_request {
        CallBindingIdentityRequest::None | CallBindingIdentityRequest::ProgramPoint => {
            (Vec::new(), Vec::new())
        }
        CallBindingIdentityRequest::PathIdentityAndProgramPoint => {
            let binding_ids: Vec<Option<String>> = report
                .rows
                .iter()
                .map(|row| {
                    let argument_id = row.argument_id.as_ref()?;
                    let argument = shape
                        .report
                        .arguments
                        .iter()
                        .find(|argument| &argument.id == argument_id)?;
                    super::row_relations::binding_identity_for_range(
                        analyzer,
                        occurrence_cache,
                        environment_cache,
                        &file,
                        shape
                            .facts
                            .as_deref()
                            .expect("call-shape binding rows retain their structural facts"),
                        argument.range,
                        cancellation,
                        diagnostics,
                    )
                })
                .collect();
            let path_identities = report
                .rows
                .iter()
                .enumerate()
                .map(|(index, row)| {
                    binding_ids[index]
                        .as_ref()
                        .map(|binding_id| format!("binding:{binding_id}"))
                        .or_else(|| {
                            row.argument_id.as_ref().and_then(|argument_id| {
                                let argument = shape
                                    .report
                                    .arguments
                                    .iter()
                                    .find(|argument| &argument.id == argument_id)?;
                                shape
                                    .facts
                                    .as_ref()?
                                    .nodes()
                                    .iter()
                                    .find_map(|node| {
                                        (node.kind == NormalizedKind::StringLiteral
                                            && node.range == argument.range)
                                            .then(|| node.string_value.clone())
                                            .flatten()
                                    })
                                    .map(|literal| format!("literal:{literal}"))
                            })
                        })
                })
                .collect();
            (binding_ids, path_identities)
        }
    };
    // Conversion proof is independent of exact argument mapping. Its typed
    // uncertainty travels on the conversion field and is charged only when a
    // consumer reads that field, not when a policy selects the binding itself.
    report.enclosing_callable = dispatch_answer
        .as_ref()
        .and_then(|answer| answer.enclosing_callable())
        .map(Arc::from);
    let report = Arc::new(report);
    // Publish the resolved member owner only for a call whose typed binder did
    // not classify the qualifier as a scope. An unestablished receiver may
    // still retain the independently proven member owner, while an associated
    // or static call must not acquire receiver identity from that owner. A Go
    // declaration beneath a type is necessarily a receiver method, so its
    // resolver-proven owner remains applicable even when its receiver clause
    // was not materialized into the shared formal layout.
    if receiver_owner_applicable {
        if receiver_type_id.is_none()
            && let Some(source_target) = source_target.as_ref()
        {
            receiver_type_id = analyzer
                .parent_of(source_target)
                .filter(CodeUnit::is_class)
                .map(|parent| parent.declaration_id().to_string());
        }
    } else {
        receiver_type_id = None;
    }
    let binding_is_complete = actual_binding_classification_is_complete(&report)
        && (signature_id.is_some() || model_layout_compatible || source_procedure_layout_proven);
    // A direct Python name whose production resolver selected one workspace
    // declaration has an exact binding selector even when the semantic oracle
    // has no runtime dispatch target (unknown/open/0). This proves the
    // declaration/formal relation only; named, ambiguous, and partial dispatch
    // answers never use this path, and `dispatch` retains its oracle answer.
    let python_direct_source_selector_proven = source_target.is_some()
        && crate::analyzer::common::language_for_file(&file) == Language::Python
        && shape.report.outcome.receiver_range.is_none()
        && native_resolution_gap.is_none()
        && dispatch.status == DispatchStatus::Unknown
        && dispatch.coverage_status == crate::analyzer::semantic::CandidateCoverage::Open
        && dispatch.target_count == 0
        && signature_id.is_some()
        && formal_layout_id.is_some();
    let selector = if diagnostic_family.is_some() {
        CallBindingSelectorProof::unavailable()
    } else if binding_is_complete
        && (dispatch.is_exact()
            || model_static_selector_proven
            || python_direct_source_selector_proven)
    {
        CallBindingSelectorProof::derived()
    } else if binding_is_complete && declaration_selector_proven {
        CallBindingSelectorProof::declaration()
    } else if binding_is_complete {
        dispatch_answer
            .as_ref()
            .and_then(|answer| {
                let key = modeled_key.as_ref()?;
                match source_target.as_ref() {
                    Some(target) => {
                        authored_selector_proof_for_source_target(analyzer, answer, target, key)
                    }
                    None => authored_selector_proof_for_external_target(analyzer, answer, key)
                        .or_else(|| {
                            closed_model_selector_proof_for_external_target(analyzer, answer, key)
                        }),
                }
            })
            .unwrap_or_else(CallBindingSelectorProof::unavailable)
    } else {
        CallBindingSelectorProof::unavailable()
    };
    let binding_incompleteness = if cancellation.is_some_and(CancellationToken::is_cancelled) {
        Incompleteness::Operational(DerivationExecutionCause::Cancelled)
    } else {
        dispatch_incompleteness
    };
    let enclosing_callable = dispatch_answer
        .as_ref()
        .and_then(|answer| answer.enclosing_callable());
    if has_semantic && (!binding_is_complete || !selector.exact) && !diagnostic_terminal_decided {
        // Keep the old reason message as the diagnostic identity. Per-site facts
        // travel in the existing source evidence and are bounded by the policy
        // adapter after grouping, before diagnostic-count admission.
        let refusal_source = CodeQuerySourceSpan {
            path: crate::path_utils::workspace_relative_slash_path(file.rel_path()),
            // The ordinary pipeline retains the exact source snapshot and its
            // line index. Reusing it avoids scanning the whole file per refusal.
            range: shape.facts.as_deref().map_or_else(
                || {
                    render::render_source_range(
                        analyzer,
                        &file,
                        &shape.report.outcome.range,
                        &mut PipelineRenderCache::default(),
                    )
                },
                |facts| render::public_range(facts, shape.report.outcome.range),
            ),
            start_byte: shape.report.outcome.range.start_byte,
            end_byte: shape.report.outcome.range.end_byte,
        };
        let binding_reasons = report.rows.iter().map(|row| row.reason).collect::<Vec<_>>();
        let dispatch_reasons = dispatch_answer
            .as_ref()
            .map(|answer| &answer.coverage_reasons);
        let receiver_reasons = dispatch_answer.as_ref().map(|answer| {
            answer
                .call_contexts
                .iter()
                .map(|context| &context.member_receiver_preparation)
                .collect::<Vec<_>>()
        });
        let reason_items =
            binding_reasons
                .iter()
                .map(|item| RefusalReasonItem {
                    label: "binding",
                    value: item,
                })
                .chain(
                    dispatch_reasons
                        .into_iter()
                        .flatten()
                        .map(|item| RefusalReasonItem {
                            label: "dispatch",
                            value: item,
                        }),
                )
                .chain(receiver_reasons.as_ref().into_iter().flatten().map(|item| {
                    RefusalReasonItem {
                        label: "receiver",
                        value: item,
                    }
                }))
                .collect::<Vec<_>>();
        let refusal_subjects = vec![CodeQueryRelatedSource {
            source: refusal_source.clone(),
            label: brokk_bifrost_core::bounded_output::bounded_diagnostic_items_reserving(
                REFUSAL_BASE_RESERVE,
                format_args!("call-binding refusal: binding={binding_reasons:?}; dispatch={dispatch_reasons:?}; receiver={receiver_reasons:?}"),
                format_args!("call-binding refusal: detail_kind=BindingDispatchReceiver"),
                reason_items.iter(),
            ).into_string(),
        }];
        if has_semantic && !binding_is_complete && !diagnostic_terminal_decided {
            push_refusal_subject(
                super::QueryExecutionState::diagnostic(
                    analyzer,
                    CodeQueryDiagnostic::new_with_gap_callable(
                        CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::single_file(&file),
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: if refusal_subject_limit.is_some() {
                                std::collections::BTreeSet::from([shape
                                    .report
                                    .outcome
                                    .site_id
                                    .clone()])
                            } else {
                                Default::default()
                            },
                            undecided_call_sites: Default::default(),
                            call_relation_facts: None,
                            uses_omissions: Vec::new(),
                            incompleteness: binding_incompleteness,
                            related: refusal_subjects.clone(),
                            source: Some(refusal_source.clone()),
                            code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: crate::analyzer::common::language_for_file(&file)
                                .config_label(),
                            message: brokk_bifrost_core::bounded_prose!(
                                "call_bindings did not establish complete actual-to-formal coverage (dispatch outcome={}, coverage={}, target_count={}, binding coverage={})",
                                dispatch.status.label(),
                                dispatch.coverage_status.label(),
                                dispatch.target_count,
                                report.coverage.label(),
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        },
                        enclosing_callable.clone(),
                    ),
                    binding_incompleteness.execution_cause(),
                ),
                refusal_subject_limit,
                file.rel_path().to_str().is_some(),
                diagnostics,
            );
        } else if has_semantic && !selector.exact && !diagnostic_terminal_decided {
            // The binding is complete, but the independent dynamic dispatch
            // proof is open. Keep this provenance before diagnostics merge.
            let dispatch_proof = ((source_target.is_some() || semantic_target_id.is_some())
                && formal_layout_id.is_some()
                && native_resolution_gap.is_none()
                && binding_incompleteness == Incompleteness::Content)
                .then(GapCapture::dispatch_diagnostic_proof);
            push_refusal_subject(
                super::QueryExecutionState::diagnostic(
                    analyzer,
                    CodeQueryDiagnostic::new_with_gap_callable(
                        CodeQueryDiagnostic {
                            origin_paths: DiagnosticOriginPaths::single_file(&file),
                            ambiguity_sites: Vec::new(),
                            has_non_utf8_refusal: false,
                            refusal_sites: if refusal_subject_limit.is_some() {
                                std::collections::BTreeSet::from([shape
                                    .report
                                    .outcome
                                    .site_id
                                    .clone()])
                            } else {
                                Default::default()
                            },
                            undecided_call_sites: Default::default(),
                            call_relation_facts: None,
                            uses_omissions: Vec::new(),
                            incompleteness: binding_incompleteness,
                            related: refusal_subjects.clone(),
                            source: Some(refusal_source.clone()),
                            code: CodeQueryDiagnosticCode::CallBindingDispatchPartial,
                            impact: CodeQueryDiagnosticImpact::Incomplete,
                            branch: Vec::new(),
                            language: crate::analyzer::common::language_for_file(&file)
                                .config_label(),
                            message: brokk_bifrost_core::bounded_prose!(
                                "call_bindings established an exact declared target and actual-to-formal mapping, but exact selector proof remains unavailable (dispatch outcome={}, coverage={}, target_count={})",
                                dispatch.status.label(),
                                dispatch.coverage_status.label(),
                                dispatch.target_count,
                            ),
                            exhausted_roots: Vec::new(),
                            withheld_rows_path: None,
                            step_index: None,
                            step_op: None,
                            no_rows_reason: None,
                            cause_codes: Vec::new(),
                        },
                        enclosing_callable.clone(),
                    ),
                    binding_incompleteness.execution_cause(),
                ),
                refusal_subject_limit,
                file.rel_path().to_str().is_some(),
                diagnostics,
            );
            if let Some(proof) = &dispatch_proof {
                proof.retained();
            }
        }
    }
    let workspace_declaration_proven = target_is_resolved_source
        && source_target.is_some()
        && declaration.is_some()
        && target_origin == Some("source")
        && signature_id.is_some()
        && formal_layout_id.is_some()
        && native_resolution_gap.is_none()
        && incomplete_callee_diagnostics.is_none()
        && binding_is_complete
        && report.coverage == CallBindingCoverage::Exhaustive
        && workspace_declaration_lookup
            .as_ref()
            .zip(source_target.as_ref())
            .is_some_and(|(proven, target)| proven == target);
    let site = CallBindingSiteValue {
        workspace_declaration_proven,
        possible_runtime_target: selected_possible_runtime_target,
        report,
        shape: shape.clone(),
        target: declaration,
        declared_target_id: source_target
            .as_ref()
            .map(|target| target.declaration_id().to_string()),
        signature_id,
        model_callable_id,
        formal_layout_id,
        dispatch,
        selector,
        semantic_target_id,
        target_origin,
        model_id,
        model_aliases,
        pack_id,
        semantic_model_provenance,
        receiver_type_id,
        modeled_key,
        program_point_id,
        binding_ids,
        path_identities,
    };
    let sites = if source_target.is_none() && !incomplete_lookup_withholds_binding {
        receiver_proof_model_bindings.map(|bindings| {
            bindings
                .into_iter()
                .map(|binding| {
                    let ModelCallBinding::Unique {
                        model_id,
                        model_callable_id,
                        pack_id,
                        receiver_type_id,
                        signature_id,
                        semantic_model_provenance,
                        model_aliases,
                        key,
                        ..
                    } = binding
                    else {
                        unreachable!("exact receiver model bindings are complete and unique")
                    };
                    let mut target_site = site.clone();
                    target_site.possible_runtime_target = any_possible_runtime_target_arm;
                    let mut target_report = target_site.report.as_ref().clone();
                    for row in &mut target_report.rows {
                        let mut digest = LengthDelimitedDigest::new(
                            b"bifrost.code_query.call_binding.target.v1",
                        );
                        digest.push(row.id.as_bytes());
                        digest.push(model_id.as_bytes());
                        row.id = digest.finish().to_string();
                    }
                    target_site.report = Arc::new(target_report);
                    target_site.model_id = Some(model_id.clone());
                    target_site.semantic_target_id = Some(model_id);
                    target_site.model_callable_id = Some(model_callable_id);
                    target_site.pack_id = Some(pack_id);
                    target_site.receiver_type_id = receiver_type_id;
                    target_site.signature_id = Some(signature_id.clone());
                    target_site.formal_layout_id = Some(signature_id);
                    target_site.semantic_model_provenance = Some(semantic_model_provenance);
                    target_site.model_aliases = model_aliases;
                    target_site.modeled_key = Some(*key);
                    target_site
                })
                .collect::<Vec<_>>()
        })
    } else {
        None
    }
    .unwrap_or_else(|| vec![site]);
    sites
        .into_iter()
        .flat_map(|site| {
            #[cfg(test)]
            BINDING_ARGUMENT_LOOKUPS.with(|count| count.set(count.get() + 1));
            let arguments: HashMap<_, _> = site
                .shape
                .report
                .arguments
                .iter()
                .enumerate()
                .map(|(index, argument)| (argument.id.as_str(), index))
                .collect();
            let indices: Vec<_> = site
                .report
                .rows
                .iter()
                .map(|row| {
                    row.argument_id.as_deref().map(|id| {
                        let ordinal = *arguments
                            .get(id)
                            .expect("a binding names an argument of its own shape");
                        u32::try_from(ordinal).expect("shape argument ordinals fit in u32")
                    })
                })
                .collect();
            (0..site.report.rows.len()).map(move |index| {
                pipeline_expansion(PipelineValue::CallBinding(Box::new(CallBindingValue {
                    site: site.clone(),
                    index,
                    argument_index: indices[index],
                })))
            })
        })
        .collect()
}

/// The exact call partition already published by the shared shape relation.
/// Missing or non-exact coverage is typed unknown; no source reparse happens
/// here, and no argument is inferred from a callee display string.
pub(super) fn structured_model_application(shape: &CallShapeValue) -> SemanticModelCallApplication {
    if !shape.report.outcome.coverage.is_exact() {
        return SemanticModelCallApplication::Unknown;
    }

    let mut positional_count = 0usize;
    let mut named_labels = Vec::new();
    let mut has_spread = false;
    for argument in &shape.report.arguments {
        has_spread |= argument.spread;
        if let Some(name) = argument.name.as_ref() {
            named_labels.push(name.clone());
        } else if !argument.spread {
            positional_count += 1;
        }
    }
    SemanticModelCallApplication::structured(positional_count, named_labels, has_spread)
}

/// What the production definition resolver names for one call site's callee
/// token.
enum ResolvedCallTarget {
    DiagnosticModelCandidates(Box<ProjectedNativeModelMemberSelection>),
    Unit(ResolvedCallTargetUnit),
    /// A successful production lookup of a source binder with no indexed
    /// callable unit. The binder does not itself identify an initializer.
    Lexical(crate::analyzer::resolution::lexical_definition::LexicalDefinition),
    Incomplete {
        unit: Option<CodeUnit>,
        lookup: IncompleteCalleeLookup,
    },
    Ambiguous,
    /// The selected-native Java operation returned several source candidates.
    /// Runtime dispatch cannot collapse that ambiguity into a model candidate.
    AmbiguousNative,
    /// The selected-native Java operation returned no source declaration.
    /// Its independent runtime-dispatch observation cannot manufacture a
    /// call-binding candidate or model identity.
    UnresolvedNative,
    Unresolved,
}

struct ResolvedCallTargetUnit {
    unit: CodeUnit,
    incomplete_native_diagnostics: Option<IncompleteCalleeLookup>,
}

/// Keep the resolver's typed evidence beside presentation diagnostics all the
/// way to the report producer. Missing or uncertified evidence fails closed.
struct IncompleteCalleeLookup {
    diagnostics: Vec<DefinitionLookupDiagnostic>,
    evidence: Option<crate::analyzer::usages::get_definition::DefinitionLookupEvidence>,
}

impl IncompleteCalleeLookup {
    fn incompleteness(&self) -> Incompleteness {
        crate::analyzer::usages::get_definition::incomplete_lookup_execution_cause(
            self.evidence.as_ref(),
        )
        .map_or(Incompleteness::Content, Incompleteness::Operational)
    }
}

/// Convert the call shape's already-resolved callee into binding evidence.
fn resolve_call_target(lookup: Option<CallTargetLookupOutcome>) -> ResolvedCallTarget {
    let Some(mut lookup) = lookup else {
        return ResolvedCallTarget::Unresolved;
    };
    let native_selected = lookup.authority.is_native_selected();
    let status = lookup.outcome.status;
    let native_incomplete = lookup.unique_incomplete_native_source_candidate().is_some();
    let mut incomplete_lookup = (status == DefinitionLookupStatus::Incomplete || native_incomplete)
        .then(|| IncompleteCalleeLookup {
            diagnostics: std::mem::take(&mut lookup.outcome.diagnostics),
            evidence: lookup.outcome.incomplete_evidence.take(),
        });
    let incomplete_native_diagnostics = native_incomplete.then(|| {
        incomplete_lookup
            .take()
            .expect("a native gap retains its lookup evidence")
    });
    if lookup.authority == DefinitionResolutionAuthority::NativeJavaSelected
        && lookup.outcome.definitions.is_empty()
        && let Some(selection) = lookup.model_member_selection.as_ref()
        && selection.selected_candidate().is_none()
    {
        return ResolvedCallTarget::DiagnosticModelCandidates(selection.clone());
    }
    let lexical_definition = lookup.outcome.lexical_definition;
    let lexical_source_available = !lookup.structure_unavailable
        && !lookup.unproven_link_unit
        && !lookup.truncated
        && lookup.exact_external_call.is_none()
        && incomplete_native_diagnostics.is_none();
    let mut definitions = lookup.outcome.definitions;
    definitions.sort();
    definitions.dedup();
    match definitions.len() {
        0 if status == DefinitionLookupStatus::Resolved && lexical_source_available => {
            match lexical_definition {
                Some(definition) => ResolvedCallTarget::Lexical(definition),
                None if native_selected => ResolvedCallTarget::UnresolvedNative,
                None => ResolvedCallTarget::Unresolved,
            }
        }
        0 if native_selected => ResolvedCallTarget::UnresolvedNative,
        0 if status == DefinitionLookupStatus::Incomplete => ResolvedCallTarget::Incomplete {
            unit: None,
            lookup: incomplete_lookup.expect("an incomplete lookup retains its typed evidence"),
        },
        0 => ResolvedCallTarget::Unresolved,
        1 if status == DefinitionLookupStatus::Resolved => {
            ResolvedCallTarget::Unit(ResolvedCallTargetUnit {
                unit: definitions.remove(0),
                incomplete_native_diagnostics: None,
            })
        }
        1 if incomplete_native_diagnostics.is_some() => {
            ResolvedCallTarget::Unit(ResolvedCallTargetUnit {
                unit: definitions.remove(0),
                incomplete_native_diagnostics,
            })
        }
        1 if status == DefinitionLookupStatus::Incomplete => ResolvedCallTarget::Incomplete {
            unit: Some(definitions.remove(0)),
            lookup: incomplete_lookup.expect("an incomplete lookup retains its typed evidence"),
        },
        _ if native_selected => ResolvedCallTarget::AmbiguousNative,
        _ => ResolvedCallTarget::Ambiguous,
    }
}

/// Select the `callable_signature` row this binding names, out of every entry
/// the target publishes.
///
/// A declaration with one entry names it. A declaration with several is either
/// an overload set sharing one identity or a C++ declaration beside its
/// definition, and both are narrowed by the same applicability rule overload
/// selection itself applies: [`CallableArity::accepts`] over the actuals the
/// call wrote. Exactly one accepting entry is the selection.
///
/// Several accepting entries are only genuinely ambiguous when they describe
/// different parameter lists. Entries that agree on every recorded parameter
/// are one signature the language published twice -- a header and its body --
/// so the entry carrying the body is named. Anything else names nothing, and
/// the row says so rather than naming entry zero (issue #2499).
///
/// An entry whose arity the adapter never recorded normally makes the whole
/// set undecidable. There is one conservative exception: two declaration-only
/// overload headers that each publish exactly as many parameter rows as the
/// call writes are both possible targets. That proves ambiguity without
/// pretending to perform the language's missing type-applicability step.
///
/// The id is minted by the same projection the `callable_signature` step
/// publishes, so it joins that domain exactly.
fn selected_signature(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    actual_count: usize,
) -> SelectedSignature {
    let declaration_site_id = declaration.site_id();
    let entries = analyzer.signature_metadata(&declaration.unit);
    let reports = callable_signature_reports(&declaration_site_id, &declaration.unit, &entries);
    signature_choice(&reports, actual_count)
}

/// Whether a source target whose declaration-site projection is unavailable
/// still publishes an overload set that the written arity cannot distinguish.
/// The temporary row-id anchor is never rendered; selection reads only the
/// adapter-owned arity and parameter metadata.
fn signature_set_is_ambiguous(
    analyzer: &dyn IAnalyzer,
    unit: &CodeUnit,
    actual_count: usize,
) -> bool {
    let entries = analyzer.signature_metadata(unit);
    let reports = callable_signature_reports("unprojected-source-target", unit, &entries);
    signature_choice(&reports, actual_count).ambiguous
}

/// What fills the resolved callee's receiver position at this call site.
///
/// `None` is the honest refusal: a language that writes its receiver as a
/// declared parameter and whose receiver expression did not resolve leaves
/// every ordinary ordinal in doubt, which is what
/// `receiver_binding_unsupported` states.
///
/// The decision order is the languages' own. Python answers from its method
/// binding alone -- `python_first_formal_is_bound` is the production binder's
/// own function, so a row can never disagree with what `call_input` binds --
/// and every other language answers from the declaration: a declared receiver
/// slot (Rust's `self`, Java's and Go's receiver parameter), otherwise the
/// published receiver contract. A call whose receiver token is a scope
/// qualifier -- `App.staticHelper(1)` -- reaches neither, and mints no receiver
/// row, because a type name binds no value. A language whose adapter records no
/// modifiers at all, such as TypeScript, cannot tell those two apart, and gets
/// the stated `receiver_binding_unsupported` row rather than silence.
fn receiver_binding(
    analyzer: &dyn IAnalyzer,
    shape: &CallShapeValue,
    formal_owner: &CodeUnit,
    layout: &FormalParameterLayout,
    contract: Option<ReceiverContract>,
    constructor_binding: bool,
    bindings: &mut CallBindingCache,
) -> Option<CallReceiverBinding> {
    let outcome = &shape.report.outcome;
    let declared_first_ordinary = python_first_formal_is_bound(
        analyzer,
        &outcome.file,
        outcome.receiver_range,
        formal_owner,
        layout,
        bindings,
        constructor_binding,
    )?;
    if constructor_binding {
        // The object the call allocates fills `__init__`'s `self`, with no
        // source syntax of its own. A module or package qualifier written
        // before the class name is a scope, not that object.
        return Some(CallReceiverBinding::Implicit {
            declared_first_ordinary,
        });
    }
    let formal_language = crate::analyzer::common::language_for_file(formal_owner.source());
    if crate::analyzer::usages::call_binding::function_call_binds_first_actual_as_receiver(
        formal_language,
        outcome.call_kind == CallKind::Function,
        layout,
    ) {
        return Some(CallReceiverBinding::FirstPositionalActual);
    }
    let Some(range) = outcome.receiver_range else {
        return Some(CallReceiverBinding::Absent);
    };
    if layout.python_binding.is_some() {
        return Some(if declared_first_ordinary {
            CallReceiverBinding::Actual {
                range,
                declared_first_ordinary,
            }
        } else {
            // A static method, or a class-qualified unbound call whose first
            // written actual is the instance: neither binds a receiver.
            CallReceiverBinding::Absent
        });
    }
    let declares_receiver_slot = layout.slots.iter().any(|slot| slot.receiver);
    Some(
        if declares_receiver_slot
            || contract == Some(ReceiverContract::Instance)
            // Kotlin declares the extension receiver outside the ordinary
            // parameter list. Other extension adapters (such as C#'s `this`
            // parameter) must establish their own consumed-slot convention.
            || (contract == Some(ReceiverContract::Extension)
                && crate::analyzer::common::language_for_file(formal_owner.source())
                    == Language::Kotlin)
        {
            CallReceiverBinding::Actual {
                range,
                declared_first_ordinary: false,
            }
        } else if receiver_is_declared_parameter(crate::analyzer::common::language_for_file(
            formal_owner.source(),
        )) {
            // Rust and Go declare every receiver they take, so a layout with
            // no receiver slot is the complete answer: `Client::new(port)` is
            // an associated function and the path before it is a scope.
            CallReceiverBinding::Absent
        } else if contract.is_none() {
            // The callee's adapter records no modifiers, so "instance method"
            // and "static method reached through its owner" are the same
            // published fact here. The row says that rather than vanishing,
            // which would read as "this call has no receiver".
            CallReceiverBinding::Unestablished { range }
        } else {
            CallReceiverBinding::Absent
        },
    )
}

#[cfg(test)]
mod diagnostic_prose_tests {
    use super::*;
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12527: forwarding unbounded lookup diagnostic collections failed policy adaptation"
    )]
    fn lookup_collection_prose_preserves_fit_and_counts_overflow() {
        let fitting = DefinitionLookupDiagnostic {
            kind: "missing".into(),
            message: "evidence".into(),
            claim: None,
        };
        assert_eq!(
            incomplete_lookup_diagnostic_message("lookup: ", std::slice::from_ref(&fitting)),
            "lookup: missing: evidence"
        );
        let huge = DefinitionLookupDiagnostic {
            kind: "missing".into(),
            message: "x".repeat(10_000),
            claim: None,
        };
        let detail = incomplete_lookup_diagnostic_message("lookup: ", &[huge, fitting]);
        assert!(detail.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(detail.contains("detail_kind=DefinitionLookupDiagnostic"));
        assert!(detail.contains("total_items=2"));
        assert!(detail.ends_with("omitted_items=2"));
    }
}
