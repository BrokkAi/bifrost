//! Source-root projection for the shared call expansion. No policy names live here.
use super::dispatch::{
    DispatchArm, DispatchBoundaryClass, DispatchCompleteness, DispatchProof, DispatchSiteAnswer,
    DispatchStatus,
};
use super::*;
use crate::analyzer::common::language_for_file;
use crate::analyzer::semantic::{
    CandidateCoverage, ExecutionTiming, GoPredeclaredBuiltin, ProcedureKind,
    ResolverOwnedExternalCalleeIdentity,
};
use crate::analyzer::usages::get_definition::{
    CallApplicationKind, CallTargetLookupOutcome, DefinitionLookupStatus,
    PREDECLARED_SYMBOL_REFERENCE_DIAGNOSTIC_KIND,
};
use brokk_bifrost_core::analyzer::model::DispatchExtensibility;
use brokk_bifrost_rql_api::structural::search::call_reachability_operands::{
    SelectedSiteKey, SinkEndpoint, SinkProvenance, operand_key,
};

/// What names the callee of one source call.
pub(super) enum CalleeEvidence {
    /// The resolver's answer for the written callee token.
    Token(Box<CallTargetLookupOutcome>),
    /// Go: the resolver bound the callee token to a predeclared function or type.
    GoPredeclared,
    /// Go: the resolver bound the callee token to a workspace type, a type
    /// alias or a type parameter, so the call converts its argument.
    GoTypeConversion,
    /// Go: dispatch selected the function literal written as the callee.
    GoInvokedLiteral,
}

pub(super) fn static_call_proof(
    callee: Option<&CalleeEvidence>,
    arm: &DispatchArm,
    no_receiver: bool,
) -> Option<StaticCallProof> {
    let lookup = match callee? {
        CalleeEvidence::Token(lookup) => lookup,
        CalleeEvidence::GoPredeclared
        | CalleeEvidence::GoTypeConversion
        | CalleeEvidence::GoInvokedLiteral => {
            return Some(StaticCallProof::DirectDeclaration);
        }
    };
    if lookup.truncated
        || lookup.structure_unavailable
        || lookup.unproven_link_unit
        || arm.proof != DispatchProof::Proven
    {
        return None;
    }
    if let Some(proof) = &lookup.exact_external_call
        && lookup.external_callee_identity.is_some()
        && lookup.external_callee_identity == arm.external_callee_identity
    {
        return match proof.call_application() {
            CallApplicationKind::PackageFunction | CallApplicationKind::ExtensionArgument => {
                Some(StaticCallProof::ExactExternalProcedure)
            }
            CallApplicationKind::BoundReceiver
                if proof.dispatch_extensibility() == Some(DispatchExtensibility::Closed) =>
            {
                Some(StaticCallProof::NonvirtualReceiver)
            }
            _ => None,
        };
    }
    if lookup.outcome.status != DefinitionLookupStatus::Resolved {
        return None;
    }
    let [target] = lookup.outcome.definitions.as_slice() else {
        return None;
    };
    if arm.target_unit.as_ref() != Some(target) {
        return None;
    }
    // This is an exact callee-token declaration binding, not a points-to target.
    // A variable or field containing a callable is not the named function declaration.
    if no_receiver
        && matches!(
            arm.target_kind,
            Some(ProcedureKind::Function | ProcedureKind::LocalFunction)
        )
    {
        return Some(StaticCallProof::DirectDeclaration);
    }
    if matches!(
        lookup.call_application,
        CallApplicationKind::PackageFunction | CallApplicationKind::ExtensionArgument
    ) {
        return Some(StaticCallProof::DirectDeclaration);
    }
    (lookup.call_application == CallApplicationKind::BoundReceiver
        && lookup.dispatch_extensibility == Some(DispatchExtensibility::Closed))
    .then_some(StaticCallProof::NonvirtualReceiver)
}

/// Whether the resolver bound a Go callee to a function or type the language declares,
/// such as `len`. A declaration that reuses the name, or an incomplete scope
/// that might hold one, produces a different answer.
pub(super) fn go_binds_predeclared(lookup: &CallTargetLookupOutcome) -> bool {
    !lookup.truncated
        && !lookup.structure_unavailable
        && !lookup.unproven_link_unit
        && lookup.outcome.status == DefinitionLookupStatus::NoDefinition
        && lookup
            .outcome
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == PREDECLARED_SYMBOL_REFERENCE_DIAGNOSTIC_KIND)
}

/// The dispatch answer for a proven Go predeclared function or type: a leaf
/// that the language supplies. Only a function has an external callee name; a
/// predeclared type is a conversion, like a workspace type.
pub(super) fn go_predeclared_dispatch(builtin: GoPredeclaredBuiltin) -> DispatchSiteAnswer {
    go_leaf_dispatch(
        format!("go:predeclared:{}", builtin.name()),
        (!builtin.is_type()).then(|| {
            ResolverOwnedExternalCalleeIdentity::new(
                Language::Go,
                "builtin".to_owned(),
                builtin.name().to_owned(),
            )
        }),
    )
}

/// The dispatch answer for a proven Go conversion: a leaf with no body. The
/// lookup must bind the callee to exactly one workspace type or type alias, or
/// an unqualified callee to a type parameter. A qualified callee may keep the
/// one exhaustive dispatch arm that selects the same type.
pub(super) fn go_conversion_dispatch(
    analyzer: &dyn IAnalyzer,
    lookup: &CallTargetLookupOutcome,
    unqualified: bool,
    answer: &DispatchSiteAnswer,
) -> Option<DispatchSiteAnswer> {
    if lookup.truncated
        || lookup.structure_unavailable
        || lookup.unproven_link_unit
        || lookup.outcome.status != DefinitionLookupStatus::Resolved
    {
        return None;
    }
    let name = match (
        lookup.outcome.definitions.as_slice(),
        &lookup.outcome.lexical_definition,
    ) {
        ([unit], None)
            if unit.is_class()
                || analyzer
                    .type_alias_provider()
                    .is_some_and(|p| p.is_type_alias(unit)) =>
        {
            if !answer.arms.is_empty()
                && !matches!(answer.arms.as_slice(), [arm] if !unqualified && answer.coverage == CandidateCoverage::Exhaustive && arm.target_unit.as_ref() == Some(unit))
            {
                return None;
            }
            unit.fq_name().to_string()
        }
        ([], Some(binding))
            if unqualified
                && answer.arms.is_empty()
                && binding.kind == crate::analyzer::DeclarationKind::TypeParameter =>
        {
            binding.identifier.clone()
        }
        _ => return None,
    };
    // A conversion has no external function name to publish in target evidence.
    Some(go_leaf_dispatch(format!("go:conversion:{name}"), None))
}

fn go_leaf_dispatch(
    target_id: String,
    external_callee_identity: Option<ResolverOwnedExternalCalleeIdentity>,
) -> DispatchSiteAnswer {
    let mut answer = DispatchSiteAnswer::interrupted(DispatchStatus::Resolved, None, None);
    answer.coverage = CandidateCoverage::Exhaustive;
    answer.has_operational_stop = false;
    answer.arms.push(DispatchArm {
        call_context: 0,
        target_kind: None,
        target_procedure: None,
        target_locator: None,
        boundary: None,
        execution_timing: ExecutionTiming::Unknown,
        target_id,
        target_path: String::new(),
        target_unit: None,
        external_callee_identity,
        exact_external_target: None,
        unmaterialized_target: None,
        proof: DispatchProof::Proven,
        override_demoted: false,
        static_member: false,
        completeness: DispatchCompleteness::Complete,
        boundary_kind: Some(DispatchBoundaryClass::External),
        boundary_reason: None,
    });
    answer
}

/// The fact of the operand written first in a Go construct. Go has comment
/// facts, and a comment may stand before the operand.
fn go_first_operand(facts: &FileFacts, node: u32) -> Option<u32> {
    let end = facts.node(node).subtree_end;
    let mut child = node + 1;
    while child < end {
        if facts.node(child).kind != NormalizedKind::Comment {
            return Some(child);
        }
        child = facts.node(child).subtree_end;
    }
    None
}

/// The call that a Go `go` statement starts.
pub(super) fn go_started_call(facts: &FileFacts, statement: u32) -> Option<u32> {
    let node = facts.node(statement);
    if node.kind != NormalizedKind::ConcurrentSpawn {
        return None;
    }
    go_first_operand(facts, statement).filter(|&call| {
        let call = facts.node(call);
        call.kind == NormalizedKind::Call && call.range.end_byte == node.range.end_byte
    })
}

/// Whether a Go call applies the function literal written as its callee, as
/// `defer func() { ... }()` does. Dispatch reports a deferred call once for each
/// exit that runs it, so every arm has to select that literal.
pub(super) fn go_invokes_literal(
    facts: &FileFacts,
    call: u32,
    answer: &DispatchSiteAnswer,
) -> bool {
    // The callee is written first. A literal below another call or passed as an
    // argument is not the callee.
    let Some(callee) = go_first_operand(facts, call) else {
        return false;
    };
    if facts.node(callee).kind != NormalizedKind::Lambda
        || facts
            .role_targets(call, Role::Arg)
            .any(|argument| argument.node == Some(callee))
    {
        return false;
    }
    let literal = facts.node(callee).range;
    answer.coverage.is_exhaustive()
        && !answer.arms.is_empty()
        && answer.arms.iter().all(|arm| {
            arm.proof == DispatchProof::Proven
                && arm.completeness == DispatchCompleteness::Complete
                && arm.target_kind == Some(ProcedureKind::Lambda)
                && arm.target_locator.as_ref().is_some_and(|locator| {
                    let span = locator.anchor().span();
                    span.start_byte() as usize == literal.start_byte
                        && span.end_byte() as usize == literal.end_byte
                })
        })
}

/// Predeclared calls and type conversions have no body. An invoked literal's
/// calls are already included in the caller's inventory.
fn go_call_has_no_separate_body(site: &CallSiteValue) -> bool {
    language_for_file(&site.0.file) == Language::Go
        && site.6.as_ref().is_some_and(|target| {
            target.static_proof == Some(StaticCallProof::DirectDeclaration)
                && target.boundary_kind.is_some()
        })
}

type SiteKey = (String, usize, usize, String);
pub(super) fn site_key(site: &CallSite) -> SiteKey {
    (
        rel_path_string(&site.file),
        site.range.start_byte,
        site.range.end_byte,
        site.callee.declaration_id().to_string(),
    )
}

/// A source root whose identity is attested by a semantic procedure.
#[derive(Clone)]
pub(super) struct ExactCallPathRoot {
    traversal_unit: CodeUnit,
    extent: Range,
    identity: String,
    is_subrange_root: bool,
    pub(super) certification_fact_nodes: usize,
}

pub(super) enum ExactRootCertification {
    Certified(ExactCallPathRoot),
    Unsupported,
    Cancelled,
    BudgetExceeded {
        budget: CodeQueryExecutionBudget,
    },
    Unavailable {
        cause: DiagnosticExecutionCause,
        detail: &'static str,
    },
}

pub(super) fn certify_exact_root(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    handle: &crate::analyzer::semantic::ProcedureHandle,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    scope: &brokk_bifrost_analysis::analyzer::AnalyzerQueryScope<'_>,
) -> ExactRootCertification {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return ExactRootCertification::Cancelled;
    }
    let mut unavailable = None;
    let mut budget = CodeQueryExecutionBudget::default();
    let mut stopped = None;
    let root = exact_root_for_procedure_inner(
        analyzer,
        file,
        handle,
        &mut unavailable,
        &mut budget,
        limits,
        cancellation,
        &mut stopped,
    );
    if let Some(stop) = stopped {
        return stop;
    }
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return ExactRootCertification::Cancelled;
    }
    let gaps = scope.captured_read_incompleteness();
    if gaps
        .iter()
        .any(|gap| gap.execution_cause() == Some(DiagnosticExecutionCause::Cancelled))
    {
        return ExactRootCertification::Cancelled;
    }
    if let Some(gap) = gaps.first() {
        return ExactRootCertification::Unavailable {
            cause: gap
                .execution_cause()
                .unwrap_or(DiagnosticExecutionCause::Provider),
            detail: "read unavailable while certifying exact call-path origin",
        };
    }
    if let Some(detail) = unavailable {
        return ExactRootCertification::Unavailable {
            cause: DiagnosticExecutionCause::Provider,
            detail,
        };
    }
    root.map_or(
        ExactRootCertification::Unsupported,
        ExactRootCertification::Certified,
    )
}

#[cfg(test)]
pub(super) fn exact_root_for_procedure(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    handle: &crate::analyzer::semantic::ProcedureHandle,
) -> Option<ExactCallPathRoot> {
    exact_root_for_procedure_inner(
        analyzer,
        file,
        handle,
        &mut None,
        &mut CodeQueryExecutionBudget::default(),
        CodeQueryExecutionLimits {
            max_fact_nodes: usize::MAX,
            ..Default::default()
        },
        None,
        &mut None,
    )
}

fn charge_exact_root_fact(
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    stopped: &mut Option<ExactRootCertification>,
) -> bool {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        *stopped = Some(ExactRootCertification::Cancelled);
        return false;
    }
    if budget.fact_nodes >= limits.max_fact_nodes {
        *stopped = Some(ExactRootCertification::BudgetExceeded { budget: *budget });
        return false;
    }
    budget.fact_nodes += 1;
    true
}

#[allow(clippy::too_many_arguments)]
fn exact_root_for_procedure_inner(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    handle: &crate::analyzer::semantic::ProcedureHandle,
    unavailable: &mut Option<&'static str>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    stopped: &mut Option<ExactRootCertification>,
) -> Option<ExactCallPathRoot> {
    use crate::analyzer::semantic::workspace_oracle::dispatch::procedure_source_extent;
    // The root is the source callable. Its locator, extent and parent are the
    // same in every body of the procedure, so any selected body certifies it.
    if handle.semantics().properties().is_synthetic
        || handle.artifact().key().path().as_path() != file.rel_path()
        || file.root() != analyzer.project().root()
        || handle.artifact().key().mount()
            != crate::analyzer::semantic::WorkspaceMountId::from_root(file.root())
    {
        return None;
    }
    let facts = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language_for_file(file))?;
    let Some(facts) = facts.structural_facts(file) else {
        *unavailable = Some("structural facts unavailable while certifying exact call-path origin");
        return None;
    };
    if facts.source_identity() != handle.artifact().key().revision().content() {
        *unavailable = Some("source revision changed while certifying exact call-path origin");
        return None;
    }
    let mut declarations: HashMap<(usize, usize), Option<(CodeUnit, Range)>> = HashMap::default();
    for unit in analyzer.declarations(file) {
        if !charge_exact_root_fact(budget, limits, cancellation, stopped) {
            return None;
        }
        if !unit.is_callable() || unit.is_synthetic() || unit.is_file_scope() {
            continue;
        }
        for range in analyzer.ranges_of(&unit) {
            if !charge_exact_root_fact(budget, limits, cancellation, stopped) {
                return None;
            }
            declarations
                .entry((range.start_byte, range.end_byte))
                .and_modify(|entry| *entry = None)
                .or_insert_with(|| Some((unit.clone(), range)));
        }
    }
    let lookup = |procedure: &crate::analyzer::semantic::ProcedureHandle| {
        declarations
            .get(&procedure_source_extent(procedure.semantics()))
            .and_then(Option::as_ref)
            .cloned()
    };
    let direct = lookup(handle);
    if direct.is_none()
        && !matches!(
            handle.semantics().kind(),
            ProcedureKind::Lambda | ProcedureKind::Closure
        )
    {
        return None;
    }
    let (start, end) = procedure_source_extent(handle.semantics());
    let mut extent = None;
    for node in facts.nodes() {
        if !charge_exact_root_fact(budget, limits, cancellation, stopped) {
            return None;
        }
        if node.kind.satisfies(NormalizedKind::Callable)
            && node.range.start_byte == start
            && node.range.end_byte == end
        {
            if direct.is_some() {
                extent = Some(node.range);
                break;
            }
            if extent.replace(node.range).is_some() {
                return None;
            }
        }
    }
    let extent = extent?;
    if let Some((unit, _)) = direct {
        let identity = unit.declaration_id().to_string();
        return Some(ExactCallPathRoot {
            traversal_unit: unit,
            extent,
            identity,
            is_subrange_root: false,
            certification_fact_nodes: budget.fact_nodes,
        });
    }
    let mut parent = handle.semantics().lexical_parent();
    while let Some(id) = parent {
        if !charge_exact_root_fact(budget, limits, cancellation, stopped) {
            return None;
        }
        let owner = handle.artifact().procedure_handle(id)?;
        if !owner.semantics().properties().is_synthetic
            && let Some((unit, _)) = lookup(&owner)
        {
            let mut digest = LengthDelimitedDigest::new(b"bifrost.call-path.semantic-root.v1");
            handle
                .semantics()
                .locator()
                .push_stable_identity(&mut digest);
            return Some(ExactCallPathRoot {
                traversal_unit: unit,
                extent,
                identity: format!("procedure:v1:{}", digest.finish()),
                is_subrange_root: true,
                certification_fact_nodes: budget.fact_nodes,
            });
        }
        parent = owner.semantics().lexical_parent();
    }
    None
}

pub(super) struct CallPathCandidate {
    site: CallSiteValue,
    path: StaticCallPath,
}
pub(super) struct CallPathProjection<'a, 's> {
    sources: Vec<CallPathSource>,
    root: DeclarationValue,
    root_location: CallPathLocation,
    root_identity: String,
    pub(super) is_subrange_root: bool,
    semantic: &'s mut Option<SemanticQueryContext<'a>>,
    selected_sinks: &'s SinkSelection,
    reached: Option<&'s mut super::reached_sinks::ReachedSinkSites>,
    candidates: Vec<CallPathCandidate>,
    evidence: CallPathEvidence,
    candidate_bytes: usize,
    coordinates: &'s mut PipelineRenderCache,
}

fn location(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    range: Range,
    cache: &mut PipelineRenderCache,
) -> Option<CallPathLocation> {
    let coordinates = cache.coordinates_for(analyzer, file, || analyzer.indexed_source(file))?;
    let source = &coordinates.source;
    if range.start_byte >= range.end_byte || range.end_byte > source.len() {
        return None;
    }
    Some(CallPathLocation {
        rel_path: rel_path_string(file),
        byte_span: range.start_byte..range.end_byte,
        display_range: range_for_offsets(
            source,
            &coordinates.line_starts,
            range.start_byte,
            range.end_byte,
        ),
    })
}

impl CallPathProjection<'_, '_> {
    pub(super) fn is_truncated(&self) -> bool {
        self.evidence.truncated
    }
    pub(super) fn observe_relation(&mut self, result: &CallRelationResult, incoming: bool) {
        if !super::relations::call_relation_result_complete(result, incoming) {
            let mut causes = result
                .diagnostics
                .iter()
                .flat_map(|diagnostic| {
                    super::relations::map_call_relation_diagnostic("unknown", diagnostic.clone())
                        .incompleteness_inventory()
                        .filter_map(Incompleteness::execution_cause)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            if result.cancelled {
                causes.push(DiagnosticExecutionCause::Cancelled);
            }
            if !result.budget_refusals.is_empty() {
                causes.push(DiagnosticExecutionCause::Budget);
            }
            if causes.is_empty() {
                causes.push(DiagnosticExecutionCause::Provider);
            }
            for cause in causes {
                self.evidence
                    .add_caused_gap(CallPathGap::RelationIncomplete, cause);
            }
            self.evidence.truncated |= result.truncated || result.cancelled;
        }
    }

    pub(super) fn missing_target_body(
        &mut self,
        target: &CodeUnit,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) {
        self.evidence.add_gap(CallPathGap::ExternalBodyUnavailable);
        diagnostics.push(incomplete_diagnostic(
            CodeQueryDiagnosticCode::SemanticResultsOmitted,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider),
            language_for_file(self.root.unit.source()).config_label(),
            brokk_bifrost_core::bounded_prose!(
                "call-reachability boundary: body unavailable for {}",
                target.declaration_id()
            ),
            Vec::new(),
        ));
    }

    pub(super) fn missing_owner_cause(&mut self, cause: DiagnosticExecutionCause) {
        self.evidence
            .add_caused_gap(CallPathGap::UnreadableOwner, cause);
    }

    pub(super) fn missing_owner(&mut self) {
        self.evidence.add_gap(CallPathGap::UnreadableOwner);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn visit(
        &mut self,
        analyzer: &dyn IAnalyzer,
        owner: &DeclarationValue,
        prefix: &[CallSiteValue],
        cache: &mut CallTraversalCache,
        budget: &mut CodeQueryExecutionBudget,
        limits: CodeQueryExecutionLimits,
        cancellation: Option<&CancellationToken>,
        diagnostics: &mut Vec<CodeQueryDiagnostic>,
    ) -> HashMap<SiteKey, CallSiteValue> {
        let allowance = limits
            .max_pipeline_rows
            .saturating_sub(budget.pipeline_rows);
        let read_scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(analyzer);
        let diagnostic_start = diagnostics.len();
        let (sites, completion) = super::relations::source_call_site_expansions(
            analyzer,
            owner,
            &CallSiteTraversalFilter::default(),
            cache,
            budget,
            limits,
            allowance,
            cancellation,
            diagnostics,
            self.semantic,
            super::relations::SourceCallInventoryMode::Reachability,
            None,
        );
        if let Err(causes) = completion {
            self.evidence.truncated = true;
            // Keep every producer cause even when its presentation diagnostic
            // was merged into an earlier operand's diagnostic.
            for cause in causes {
                self.evidence
                    .add_caused_gap(CallPathGap::RelationIncomplete, cause);
            }
            let causes = diagnostics[diagnostic_start..]
                .iter()
                .filter_map(|d| d.incompleteness.execution_cause())
                .collect::<Vec<_>>();
            for cause in causes {
                self.evidence
                    .add_caused_gap(CallPathGap::RelationIncomplete, cause);
            }
        }
        for gap in read_scope.captured_read_incompleteness() {
            self.evidence.add_caused_gap(
                CallPathGap::RelationIncomplete,
                gap.execution_cause()
                    .unwrap_or(DiagnosticExecutionCause::Provider),
            );
        }
        let mut certified = HashMap::default();
        let mut sites = sites
            .into_iter()
            .filter_map(|site| match site.value {
                PipelineValue::CallSite(site) => Some(site),
                _ => None,
            })
            .collect::<Vec<_>>();
        sites.sort_by_cached_key(|site| site_key(&site.0));
        for site in sites {
            if budget.provenance_steps >= limits.max_pipeline_rows {
                self.evidence.truncated = true;
                self.evidence.add_gap(CallPathGap::ExecutionBudget);
                break;
            }
            budget.provenance_steps += 1;
            if let Some(reached) = self.reached.as_mut()
                && !reached.insert(&site, budget, limits)
            {
                self.evidence.truncated = true;
                self.evidence.add_gap(CallPathGap::ExecutionBudget);
                break;
            }
            let Some(proof) = site.6.as_ref().and_then(|target| target.static_proof) else {
                self.evidence.add_gap(CallPathGap::UncertifiedDispatch);
                continue;
            };
            let target = if site.0.callee.is_callable() {
                site.0.callee.declaration_id().to_string()
            } else if go_call_has_no_separate_body(&site) {
                site.6
                    .as_ref()
                    .and_then(|target| target.target_id.clone())
                    .expect("a certified Go call names its target")
            } else {
                self.evidence.add_gap(CallPathGap::ExternalBodyUnavailable);
                let Some(target) = site.6.as_ref().and_then(|target| target.target_id.clone())
                else {
                    self.evidence.add_gap(CallPathGap::UncertifiedDispatch);
                    continue;
                };
                diagnostics.push(incomplete_diagnostic(
                    CodeQueryDiagnosticCode::SemanticResultsOmitted,
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider),
                    language_for_file(&site.0.file).config_label(),
                    brokk_bifrost_core::bounded_prose!(
                        "call-reachability boundary: external body {target} unavailable at {}:{}..{}",
                        rel_path_string(&site.0.file), site.0.range.start_byte, site.0.range.end_byte,
                    ),
                    Vec::new(),
                ));
                target
            };
            // The inventory pass retains no path certificates. Once all
            // reached anchors are known, the ordinary sink plan evaluates
            // its shared dependencies once under that endpoint demand.
            // Every certified edge remains available in both passes.
            if self.reached.is_some() || !self.selected_sinks.contains(analyzer, &site) {
                certified.insert(site_key(&site.0), *site);
                continue;
            }
            let Some(call_location) =
                location(analyzer, &site.0.file, site.0.range, self.coordinates)
            else {
                self.evidence
                    .add_gap(CallPathGap::MissingExpansionProvenance);
                continue;
            };
            let mut edges = Vec::with_capacity(prefix.len() + 1);
            for (index, edge) in prefix.iter().enumerate() {
                let Some(edge_location) =
                    location(analyzer, &edge.0.file, edge.0.range, self.coordinates)
                else {
                    self.evidence
                        .add_gap(CallPathGap::MissingExpansionProvenance);
                    break;
                };
                let via_closure = match edge.7 {
                    Some(closure) => {
                        let Some(location) =
                            location(analyzer, &edge.0.file, closure.range, self.coordinates)
                        else {
                            self.evidence
                                .add_gap(CallPathGap::MissingExpansionProvenance);
                            break;
                        };
                        Some(location)
                    }
                    None => None,
                };
                edges.push(CallPathEdge {
                    caller: if index == 0 {
                        self.root_identity.clone()
                    } else {
                        edge.0.caller.declaration_id().to_string()
                    },
                    call_site: edge_location,
                    static_target: edge.0.callee.declaration_id().to_string(),
                    proof: edge
                        .6
                        .as_ref()
                        .and_then(|target| target.static_proof)
                        .expect("only certified edges enter the predecessor arena"),
                    via_closure,
                });
            }
            if edges.len() != prefix.len() {
                continue;
            }
            let via_closure = match site.7 {
                Some(closure) => {
                    let Some(location) =
                        location(analyzer, &site.0.file, closure.range, self.coordinates)
                    else {
                        self.evidence
                            .add_gap(CallPathGap::MissingExpansionProvenance);
                        continue;
                    };
                    Some(location)
                }
                None => None,
            };
            edges.push(CallPathEdge {
                caller: if prefix.is_empty() {
                    self.root_identity.clone()
                } else {
                    owner.unit.declaration_id().to_string()
                },
                call_site: call_location,
                static_target: target,
                proof,
                via_closure,
            });
            for source in &self.sources {
                if budget.pipeline_rows >= limits.max_pipeline_rows
                    || budget.provenance_steps.saturating_add(edges.len())
                        > limits.max_pipeline_rows
                {
                    self.evidence.truncated = true;
                    self.evidence.add_gap(CallPathGap::ExecutionBudget);
                    break;
                }
                budget.pipeline_rows += 1;
                budget.provenance_steps += edges.len();
                let path = StaticCallPath {
                    source: source.clone(),
                    primary_root: self.root_location.clone(),
                    root_identity: self.root_identity.clone(),
                    edges: edges.clone(),
                };
                let certificate = CallPathEvidence {
                    paths: vec![path],
                    coverage: CallPathCoverage::Complete,
                    operational_causes: Vec::new(),
                    truncated: false,
                };
                let bytes = certificate.retained_bytes();
                let retained = budget.retained_evidence_bytes.saturating_add(bytes);
                if retained > limits.semantic.max_retained_bytes {
                    self.evidence.truncated = true;
                    self.evidence.add_gap(CallPathGap::ExecutionBudget);
                    break;
                }
                budget.retained_evidence_bytes = retained;
                self.candidate_bytes = self.candidate_bytes.saturating_add(bytes);
                self.candidates.push(CallPathCandidate {
                    site: *site.clone(),
                    path: certificate.paths.into_iter().next().expect("one candidate"),
                });
            }
            certified.insert(site_key(&site.0), *site);
        }
        if self.evidence.truncated {
            analyzer.mark_execution_dependent();
        }
        certified
    }
}

// The operator projects selected sink rows back to source roots. Keep advisory
// uncertainty from contributing sink branches at that projection boundary: root
// provenance describes the source plan, not the sink plan's internal branches.
fn lift_projection_advisories(
    diagnostics: &mut [CodeQueryDiagnostic],
    branches: &[&[usize]],
    incomplete_provenance: bool,
) {
    for diagnostic in diagnostics {
        if diagnostic.impact == CodeQueryDiagnosticImpact::Advisory
            && (incomplete_provenance
                || branches
                    .iter()
                    .any(|branch| branch.starts_with(&diagnostic.branch)))
        {
            diagnostic.branch.clear();
            diagnostic.ambiguity_sites.clear();
        }
    }
}

struct SinkSelection {
    endpoints: SelectionEndpoints,
    consumed_coverage: consumed_coverage::ConsumedCoverage,
    gap_receipt: GapReceipt,
    truncated: bool,
    has_withholding: bool,
    diagnostics: std::ops::Range<usize>,
    receipt: Option<(
        Arc<[crate::analyzer::read_ledger::ReadKey]>,
        brokk_bifrost_core::analyzer::memo_attribution::ReadChannels,
    )>,
    #[cfg(any(test, feature = "test-support"))]
    probe: Option<super::reached_sinks::CallReachabilityDemandProbe>,
}

pub(super) fn sink_endpoints(rows: &[PipelineRow]) -> Vec<SinkEndpoint> {
    rows.iter()
        .filter_map(|row| {
            let (file, range, target) = match &row.value {
                PipelineValue::StructuralMatch(seed) => (&seed.file, seed_range(seed), None),
                PipelineValue::CallSite(site) => (
                    &site.0.file,
                    site.0.range,
                    site.6.as_ref().and_then(|target| target.target_id.clone()),
                ),
                PipelineValue::DispatchTarget(target) => (
                    target.file(),
                    target.site.range,
                    Some(target.arm().target_id.clone()),
                ),
                _ => return None,
            };
            Some(SinkEndpoint {
                site: (
                    rel_path_string(file),
                    range.start_byte,
                    range.end_byte,
                    target,
                ),
                provenance: SinkProvenance {
                    branches: row
                        .traces
                        .iter()
                        .map(|trace| trace.branch.clone())
                        .collect(),
                    incomplete: row.provenance_truncated || row.traces.is_empty(),
                },
            })
        })
        .collect()
}

fn sink_endpoint_payload_bytes(endpoint: &SinkEndpoint) -> usize {
    endpoint.site.0.capacity()
        + endpoint.site.3.as_ref().map_or(0, String::capacity)
        + endpoint.provenance.branches.capacity() * std::mem::size_of::<Vec<usize>>()
        + endpoint
            .provenance
            .branches
            .iter()
            .map(|branch| branch.capacity() * std::mem::size_of::<usize>())
            .sum::<usize>()
}

enum SelectionEndpoints {
    Owned(Vec<SinkEndpoint>),
    Shared(Arc<CallReachabilitySinkProduct>),
}

impl SinkSelection {
    fn retained_bytes(&self) -> usize {
        let SelectionEndpoints::Owned(endpoints) = &self.endpoints else {
            return 0; // The supplied operand owns its storage and accounting.
        };
        endpoints.capacity() * std::mem::size_of::<SinkEndpoint>()
            + endpoints
                .iter()
                .map(sink_endpoint_payload_bytes)
                .sum::<usize>()
    }

    fn endpoints(&self) -> &[SinkEndpoint] {
        match &self.endpoints {
            SelectionEndpoints::Owned(rows) => rows,
            SelectionEndpoints::Shared(product) => &product.endpoints,
        }
    }

    fn matching(&self, key: &SelectedSiteKey) -> std::ops::Range<usize> {
        let endpoints = self.endpoints();
        let first = endpoints.partition_point(|endpoint| endpoint.site < *key);
        let count = endpoints[first..].partition_point(|endpoint| endpoint.site == *key);
        first..first + count
    }

    fn contains(&self, analyzer: &dyn IAnalyzer, site: &CallSiteValue) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(probe) = &self.probe {
            probe.lookup();
        }
        if let Some((keys, channels)) = &self.receipt {
            brokk_bifrost_analysis::analyzer::i_analyzer::replay_shared_query_read_receipt(
                analyzer, keys, *channels,
            );
        }
        let key = (
            rel_path_string(&site.0.file),
            site.0.range.start_byte,
            site.0.range.end_byte,
            None,
        );
        !self.matching(&key).is_empty()
            || site
                .6
                .as_ref()
                .and_then(|target| target.target_id.clone())
                .is_some_and(|target| {
                    !self
                        .matching(&(key.0, key.1, key.2, Some(target)))
                        .is_empty()
                })
    }
}

fn select_sinks(
    token: QueryToken<'_>,
    sinks: &CodeQueryPlan,
    authored_path: &[usize],
    reached: Arc<super::reached_sinks::ReachedSinkSites>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> SinkSelection {
    let sink_diagnostic_start = diagnostics.len();
    if let Some(product) = state
        .scope
        .reachability_operands
        .as_ref()
        .and_then(|operands| operands.sinks.get(&operand_key(sinks)))
    {
        diagnostics.extend(product.result.diagnostics.clone());
        if let Some(obligations) = state.capability_obligations {
            obligations.prefix_child(1, &mut diagnostics[sink_diagnostic_start..]);
        }
        let incomplete = product.result.completion != CodeQueryCompletion::Complete
            || !matches!(product.result.gap_receipt, GapReceipt::NoGap);
        return SinkSelection {
            endpoints: SelectionEndpoints::Shared(Arc::clone(product)),
            consumed_coverage: {
                let mut coverage = consumed_coverage::ConsumedCoverage::default();
                if state.collect_consumed_coverage {
                    coverage.mark_unknown();
                }
                coverage
            },
            gap_receipt: product.result.gap_receipt.clone(),
            truncated: incomplete,
            has_withholding: incomplete && units::plan_contains_difference(sinks),
            diagnostics: sink_diagnostic_start..diagnostics.len(),
            receipt: None,
            #[cfg(any(test, feature = "test-support"))]
            probe: state.scope.reachability_probe.clone(),
        };
    }
    let before = state.budget;
    // Keep the same capture identity as the traversal's scoped caches. A
    // nested capture would turn their legitimate hits into unattributed reads.
    let reached = Some(reached);
    #[cfg(any(test, feature = "test-support"))]
    let reached = if super::reached_sinks::call_reachability_global_reference_active(
        state.analyzer.project().root(),
    ) {
        None
    } else {
        reached
    };
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "call_reachability.sink_demand reached_sites={}",
            reached.as_ref().map_or(0, |sites| sites.len())
        )
    });
    let selected = execute_sink_plan(
        token,
        sinks,
        authored_path,
        reached,
        state,
        limits,
        diagnostics,
    );
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "call_reachability.sink_evaluation pipeline_rows={} selected_rows={} truncated={}",
            state
                .budget
                .pipeline_rows
                .saturating_sub(before.pipeline_rows),
            selected.rows.len(),
            selected.is_truncated(),
        )
    });
    // Snapshot the enclosing query's receipt. It conservatively includes the
    // preceding source/traversal reads, all already owned by this continuation.
    // Immutable canonical keys share the ledger's accounted snapshot storage.
    let receipt = state
        .analyzer
        .current_thread_read_ledger()
        .map(|ledger| (ledger.canonical_keys(), ledger.channels()));
    #[cfg(any(test, feature = "test-support"))]
    if let Some(probe) = &state.scope.reachability_probe {
        probe.filled(
            state
                .budget
                .pipeline_rows
                .saturating_sub(before.pipeline_rows),
            state
                .budget
                .scanned_files
                .saturating_sub(before.scanned_files),
        );
    }
    let mut endpoints = sink_endpoints(&selected.rows);
    endpoints.sort_by(|left, right| left.site.cmp(&right.site));
    let sink_gap = selected.gap_receipt.clone();
    let truncated = selected.is_truncated() || !matches!(sink_gap, GapReceipt::NoGap);
    SinkSelection {
        endpoints: SelectionEndpoints::Owned(endpoints),
        consumed_coverage: selected.consumed_coverage,
        truncated,
        gap_receipt: sink_gap,
        has_withholding: !selected.withholding.is_empty(),
        diagnostics: sink_diagnostic_start..diagnostics.len(),
        receipt,
        #[cfg(any(test, feature = "test-support"))]
        probe: state.scope.reachability_probe.clone(),
    }
}

fn execute_sink_plan(
    token: QueryToken<'_>,
    sinks: &CodeQueryPlan,
    authored_path: &[usize],
    reached: Option<Arc<super::reached_sinks::ReachedSinkSites>>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let query = CodeQuery {
        schema_version: 1,
        plan: sinks.clone(),
        limit: limits.max_pipeline_rows,
        result_detail: CodeQueryResultDetail::Full,
        execution_mode: CodeQueryExecutionMode::Results,
    };
    let logical =
        LogicalQueryPlan::lower(&query).expect("the enclosing query validated its sink plan");
    let physical = PhysicalQueryPlan::select_with_parallel_union(logical, None, 0);
    let old_demand = std::mem::replace(
        &mut state.sink_demand,
        reached.map(|sites| super::reached_sinks::SinkDemandExecution::new(sites, &physical)),
    );
    let old_scope = state.scope.clone();
    state.scope = old_scope.nested_workspace_plan();
    let sink_files = state
        .scope
        .workspace_files()
        .map_or_else(|| state.analyzer.analyzed_files(), <[ProjectFile]>::to_vec);
    let sink_languages = super::ScannedLanguages::of(&sink_files, None);
    let old_languages = std::mem::replace(&mut state.scanned_languages, sink_languages);
    state.evict_seed_cache();
    let old_outputs = std::mem::replace(&mut state.step_outputs, vec![0; physical.node_count()]);
    let old_profile = state.profile.take();
    let old_parallel = state.parallel_seed_budget.take();
    let old_anchors = state.call_cache.owned_call_anchors.take();
    let old_prefix_len = state.authored_plan_prefix.len();
    // Lowering restarts the local paths at the sink root. In the outer query
    // the sink is authored as child 1 of this reachability operator.
    state.authored_plan_prefix.extend_from_slice(authored_path);
    state.authored_plan_prefix.push(1);
    let mut sink_diagnostics = Vec::new();
    let result = {
        let mut scoped = state.enter_isolated_reporting_scope();
        execute_plan(
            &physical,
            token,
            physical.root(),
            &mut scoped,
            limits,
            None,
            &mut sink_diagnostics,
            &mut None,
        )
    };
    if let Some(obligations) = state.capability_obligations {
        obligations.prefix_child(1, &mut sink_diagnostics);
    }
    diagnostics.extend(sink_diagnostics);
    state.authored_plan_prefix.truncate(old_prefix_len);
    state.scope = old_scope;
    state.sink_demand = old_demand;
    state.scanned_languages = old_languages;
    state.evict_seed_cache();
    state.step_outputs = old_outputs;
    state.profile = old_profile;
    state.parallel_seed_budget = old_parallel;
    state.call_cache.owned_call_anchors = old_anchors;
    result
}

#[allow(clippy::too_many_arguments)]
fn source_root(
    analyzer: &dyn IAnalyzer,
    value: &PipelineValue,
    declarations: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
    coordinates: &mut PipelineRenderCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    reuse: &mut ReuseVerdict,
) -> Option<(DeclarationValue, CallPathSource)> {
    let (root, source_location) = match value {
        PipelineValue::Declaration(root) => (
            root.clone(),
            location(analyzer, root.unit.source(), root.range, coordinates)?,
        ),
        PipelineValue::StructuralMatch(seed) => {
            let root = super::relations::certified_source_declaration_value(
                analyzer,
                seed,
                declarations,
                budget,
                limits,
                cancellation,
                reuse,
            )?;
            (
                root,
                location(analyzer, &seed.file, seed_range(seed), coordinates)?,
            )
        }
        _ => return None,
    };
    if !root.unit.is_callable() || root.unit.is_synthetic() {
        return None;
    }
    let identity = format!(
        "{}:{}:{}",
        source_location.rel_path, source_location.byte_span.start, source_location.byte_span.end
    );
    Some((
        root,
        CallPathSource {
            location: source_location,
            identity,
            expansion_origin: None,
        },
    ))
}

/// Coverage already records the producer's actual stop. Authored depth and
/// semantic traversal gaps do not imply an execution budget refusal.
fn coverage_incompleteness(evidence: &CallPathEvidence) -> Incompleteness {
    let gaps = match &evidence.coverage {
        CallPathCoverage::Complete => &[][..],
        CallPathCoverage::Incomplete(gaps) => gaps.as_slice(),
    };
    if evidence
        .operational_causes
        .contains(&DiagnosticExecutionCause::Cancelled)
        || gaps.contains(&CallPathGap::Cancelled)
    {
        Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)
    } else if evidence
        .operational_causes
        .contains(&DiagnosticExecutionCause::Budget)
        || gaps.contains(&CallPathGap::ExecutionBudget)
    {
        Incompleteness::Operational(DiagnosticExecutionCause::Budget)
    } else if evidence
        .operational_causes
        .contains(&DiagnosticExecutionCause::Provider)
        || (evidence.operational_causes.is_empty()
            && gaps
                .iter()
                .any(|gap| *gap != CallPathGap::DepthBoundReached))
    {
        Incompleteness::Operational(DiagnosticExecutionCause::Provider)
    } else {
        assert!(!gaps.is_empty());
        evidence
            .operational_causes
            .first()
            .copied()
            .map_or(Incompleteness::Content, Incompleteness::Operational)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute(
    token: QueryToken<'_>,
    sources: PlanExecution,
    sinks: &CodeQueryPlan,
    authored_path: &[usize],
    depth: Option<std::num::NonZeroUsize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    terminal_cap: Option<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    execute_with_exact_root(
        token,
        sources,
        sinks,
        authored_path,
        depth,
        state,
        limits,
        terminal_cap,
        diagnostics,
        None,
    )
}

pub(super) fn execute_exact_root(
    token: QueryToken<'_>,
    root: &ExactCallPathRoot,
    sinks: &CodeQueryPlan,
    depth: Option<std::num::NonZeroUsize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> PlanExecution {
    let value = PipelineValue::Declaration(DeclarationValue::new(
        root.traversal_unit.clone(),
        root.extent,
    ));
    let mut row = PipelineRow {
        value,
        traces: Vec::new(),
        provenance_truncated: false,
        row_projection: Vec::new(),
        tracked_bytes: 0,
        call_path_evidence: None,
    };
    refresh_pipeline_row_bytes(&mut row);
    let mut reservation = MemoryReservation::new(state.memory_budget.clone());
    if let Err(exceeded) =
        reserve_query_bytes(&mut state.seed_cache, &mut reservation, row.tracked_bytes)
    {
        push_memory_budget_diagnostic(diagnostics, exceeded, "call_reachability");
        // dual-write: state
        state.mark_execution_dependent();
        return PlanExecution::truncated();
    }
    let sources = PlanExecution::new(vec![row], false, reservation);
    execute_with_exact_root(
        token,
        sources,
        sinks,
        &[],
        depth,
        state,
        limits,
        None,
        diagnostics,
        Some(root),
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_with_exact_root(
    token: QueryToken<'_>,
    sources: PlanExecution,
    sinks: &CodeQueryPlan,
    authored_path: &[usize],
    depth: Option<std::num::NonZeroUsize>,
    state: &mut QueryExecutionState<'_>,
    limits: CodeQueryExecutionLimits,
    terminal_cap: Option<usize>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    exact: Option<&ExactCallPathRoot>,
) -> PlanExecution {
    type RootKey = (String, usize, usize, String);
    type SourceGroup = (
        DeclarationValue,
        Vec<CallPathSource>,
        PipelineRow,
        String,
        bool,
    );
    let mut grouped: BTreeMap<RootKey, SourceGroup> = BTreeMap::new();
    let mut declarations = HashMap::default();
    let mut coordinates = PipelineRenderCache::default();
    let mut truncated = sources.is_truncated();
    let source_withholding = !sources.withholding.is_empty();
    let mut consumed_coverage = sources.consumed_coverage;
    // Reachability can move findings to other files, so a source gap has no
    // remaining file-local attribution, even when no source row was retained.
    let source_gap = sources.gap_receipt.forget_file_attribution();
    let mut source_reservation = sources.reservation;
    for row in sources.rows {
        let exact_source = exact.and_then(|exact| {
            let root = DeclarationValue::new(exact.traversal_unit.clone(), exact.extent);
            let source_location = location(
                state.analyzer,
                root.unit.source(),
                root.range,
                &mut coordinates,
            )?;
            Some((
                root,
                CallPathSource {
                    identity: exact.identity.clone(),
                    location: source_location,
                    expansion_origin: None,
                },
            ))
        });
        let Some((root, source)) = exact_source.or_else(|| {
            if exact.is_some() {
                None
            } else {
                source_root(
                    state.analyzer,
                    &row.value,
                    &mut declarations,
                    &mut coordinates,
                    &mut state.budget,
                    limits,
                    state.cancellation,
                    &mut state.reuse,
                )
            }
        }) else {
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                if state
                    .cancellation
                    .is_some_and(CancellationToken::is_cancelled)
                {
                    Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)
                } else if state
                    .budget
                    .fact_nodes
                    .saturating_add(state.budget.examined_references)
                    >= limits.max_fact_nodes
                {
                    Incompleteness::Operational(DiagnosticExecutionCause::Budget)
                } else {
                    Incompleteness::Content
                },
                "workspace",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "call-reachability could not certify source ownership",
                ),
                Vec::new(),
            ));
            truncated = true;
            source_reservation.release(row.tracked_bytes);
            continue;
        };
        let key = (
            rel_path_string(root.unit.source()),
            root.range.start_byte,
            root.range.end_byte,
            root.unit.declaration_id().to_string(),
        );
        if let Some((_, sources, retained, _, _)) = grouped.get_mut(&key) {
            sources.push(source);
            merge_pipeline_provenance(retained, row.traces, row.provenance_truncated);
        } else {
            let root_identity = exact.map_or_else(
                || root.unit.declaration_id().to_string(),
                |root| root.identity.clone(),
            );
            let subrange = exact.is_some_and(|root| root.is_subrange_root);
            grouped.insert(key, (root, vec![source], row, root_identity, subrange));
        }
    }
    // Source provenance is bounded just like ordinary set rows. If that
    // bound clipped a contributing source branch, do not discharge its advice.
    if grouped
        .values()
        .any(|(_, _, row, _, _)| row.provenance_truncated)
    {
        lift_projection_advisories(diagnostics, &[], true);
    }
    let mut rows = Vec::new();
    let mut reservation = MemoryReservation::new(state.memory_budget.clone());
    // First inventory the reachable sites without allocating source-by-sink
    // path certificates. The second pass uses the same cached relations and
    // predecessor order to construct certificates only for demanded matches.
    let mut reached = super::reached_sinks::ReachedSinkSites::default();
    let inventory_selection = SinkSelection {
        endpoints: SelectionEndpoints::Owned(Vec::new()),
        consumed_coverage: Default::default(),
        gap_receipt: GapReceipt::NoGap,
        truncated: false,
        has_withholding: false,
        diagnostics: diagnostics.len()..diagnostics.len(),
        receipt: None,
        #[cfg(any(test, feature = "test-support"))]
        probe: None,
    };
    for (root, sources, _, root_identity, is_subrange_root) in grouped.values() {
        let Some(root_location) = location(
            state.analyzer,
            root.unit.source(),
            root.range,
            &mut coordinates,
        ) else {
            truncated = true;
            continue;
        };
        let mut inventory = CallPathProjection {
            sources: sources.clone(),
            coordinates: &mut coordinates,
            root: root.clone(),
            root_location,
            root_identity: root_identity.clone(),
            is_subrange_root: *is_subrange_root,
            semantic: &mut state.semantic,
            selected_sinks: &inventory_selection,
            reached: Some(&mut reached),
            candidates: Vec::new(),
            candidate_bytes: 0,
            evidence: CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            },
        };
        let filter = CallTraversalFilter {
            depth: depth.unwrap_or(std::num::NonZeroUsize::MAX),
            proof: Some(UsageProof::Proven),
            ..Default::default()
        };
        let step = QueryStep::Callees(filter.clone());
        let mut probe = expansions::CallDepthProbeInput::for_consumer(depth.is_some());
        let diagnostic_start = diagnostics.len();
        let (_, stopped) = expansions::call_declaration_expansions(
            state.analyzer,
            token,
            root,
            &step,
            &filter,
            &mut state.indexed_declarations,
            &mut state.call_cache,
            &mut state.budget,
            limits,
            limits.max_pipeline_rows,
            state.cancellation,
            diagnostics,
            &mut state.cache_profile,
            &mut probe,
            Some(&mut inventory),
        );
        if stopped {
            let mut causes = diagnostics[diagnostic_start..]
                .iter()
                .filter_map(|d| d.incompleteness.execution_cause())
                .collect::<Vec<_>>();
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                causes.push(DiagnosticExecutionCause::Cancelled);
            }
            if causes.is_empty() {
                causes.push(DiagnosticExecutionCause::Provider);
            }
            for cause in causes {
                inventory
                    .evidence
                    .add_caused_gap(CallPathGap::RelationIncomplete, cause);
            }
        }
        // An incomplete inventory never certifies absence outside its explored
        // region. Keep the same boundary causes even if the second pass cannot
        // reach them under the remaining grant.
        if stopped
            || inventory.evidence.coverage != CallPathCoverage::Complete
            || inventory.evidence.truncated
        {
            truncated = true;
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                coverage_incompleteness(&inventory.evidence),
                language_for_file(root.unit.source()).config_label(),
                brokk_bifrost_core::bounded_prose!(
                    "call-reachability coverage (caller depth {:?}): {:?}",
                    depth.map(std::num::NonZeroUsize::get),
                    inventory.evidence.coverage
                ),
                Vec::new(),
            ));
        }
    }
    brokk_bifrost_core::profiling::note_with(|| {
        format!(
            "call_reachability.source_inventory source_roots={} reached_sites={} incomplete={truncated}",
            grouped.len(),
            reached.len(),
        )
    });
    let inventory_bytes = reached.retained_bytes();
    let reached = Arc::new(reached);
    let mut sink_selection = (!grouped.is_empty()).then(|| {
        select_sinks(
            token,
            sinks,
            authored_path,
            reached,
            state,
            limits,
            diagnostics,
        )
    });
    state.budget.retained_evidence_bytes = state
        .budget
        .retained_evidence_bytes
        .saturating_sub(inventory_bytes);
    if let Some(selection) = &mut sink_selection {
        let allowance = limits
            .semantic
            .max_retained_bytes
            .saturating_sub(state.budget.retained_evidence_bytes);
        let refused = selection.retained_bytes() > allowance;
        if refused {
            let SelectionEndpoints::Owned(endpoints) = &mut selection.endpoints else {
                unreachable!("a shared operand has no owned retention charge")
            };
            let mut retained = 0usize;
            let keep = endpoints
                .iter()
                .take_while(|endpoint| {
                    let next = retained
                        .saturating_add(std::mem::size_of::<SinkEndpoint>())
                        .saturating_add(sink_endpoint_payload_bytes(endpoint));
                    if next > allowance {
                        return false;
                    }
                    retained = next;
                    true
                })
                .count();
            endpoints.truncate(keep);
            endpoints.shrink_to_fit();
        }
        if refused {
            selection.truncated = true;
            state.mark_execution_dependent();
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                Incompleteness::Operational(DiagnosticExecutionCause::Budget),
                "workspace",
                brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE, format_args!("call-reachability boundary: sink membership exceeded the semantic retained-byte allowance")),
                Vec::new(),
            ));
        }
    }
    let membership_bytes = sink_selection
        .as_ref()
        .map_or(0, SinkSelection::retained_bytes);
    state.budget.retained_evidence_bytes = state
        .budget
        .retained_evidence_bytes
        .saturating_add(membership_bytes);
    for (_, (root, mut sources, mut row, root_identity, is_subrange_root)) in grouped {
        let selected_sinks = sink_selection
            .as_ref()
            .expect("a source group selected sinks");
        sources.sort_by_key(|source| {
            (
                source.location.rel_path.clone(),
                source.location.byte_span.start,
                source.location.byte_span.end,
            )
        });
        sources.dedup();
        let Some(root_location) = location(
            state.analyzer,
            root.unit.source(),
            root.range,
            &mut coordinates,
        ) else {
            truncated = true;
            continue;
        };
        let mut projection = CallPathProjection {
            sources,
            coordinates: &mut coordinates,
            root: root.clone(),
            root_location,
            root_identity,
            is_subrange_root,
            semantic: &mut state.semantic,
            selected_sinks,
            reached: None,
            candidates: Vec::new(),
            candidate_bytes: 0,
            evidence: CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            },
        };
        let filter = CallTraversalFilter {
            depth: depth.unwrap_or(std::num::NonZeroUsize::MAX),
            proof: Some(UsageProof::Proven),
            ..Default::default()
        };
        let step = QueryStep::Callees(filter.clone());
        let mut probe = expansions::CallDepthProbeInput::for_consumer(depth.is_some());
        let diagnostic_start = diagnostics.len();
        let (_, stopped) = expansions::call_declaration_expansions(
            state.analyzer,
            token,
            &root,
            &step,
            &filter,
            &mut state.indexed_declarations,
            &mut state.call_cache,
            &mut state.budget,
            limits,
            limits.max_pipeline_rows,
            state.cancellation,
            diagnostics,
            &mut state.cache_profile,
            &mut probe,
            Some(&mut projection),
        );
        if stopped {
            let mut causes = diagnostics[diagnostic_start..]
                .iter()
                .filter_map(|d| d.incompleteness.execution_cause())
                .collect::<Vec<_>>();
            if state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                causes.push(DiagnosticExecutionCause::Cancelled);
            }
            if causes.is_empty() {
                causes.push(DiagnosticExecutionCause::Provider);
            }
            for cause in causes {
                projection
                    .evidence
                    .add_caused_gap(CallPathGap::RelationIncomplete, cause);
            }
        }
        let CallPathProjection {
            candidates,
            mut evidence,
            candidate_bytes,
            ..
        } = projection;
        if let Some(caller_depth) = depth {
            let status = expansions::probe_call_depth_bound(
                state.analyzer,
                token,
                &step,
                &filter,
                &mut state.call_cache,
                &mut state.budget,
                limits,
                state.cancellation,
                &mut probe,
            );
            join_depth_bound_status(&mut state.depth_bound_status, Some(status));
            probe.record_coverage(status, caller_depth, &mut evidence);
        }
        if selected_sinks.truncated {
            let causes = diagnostics[selected_sinks.diagnostics.clone()]
                .iter()
                .filter_map(|d| d.incompleteness.execution_cause())
                .collect::<Vec<_>>();
            if causes.is_empty() {
                evidence.add_gap(CallPathGap::RelationIncomplete);
            }
            for cause in causes {
                evidence.add_caused_gap(CallPathGap::RelationIncomplete, cause);
            }
        }
        if !candidates.is_empty() {
            let selected = selected_sinks.endpoints();
            let sink_diagnostics = &selected_sinks.diagnostics;
            let mut contributing_rows = BTreeSet::new();
            evidence.paths.extend(
                candidates
                    .into_iter()
                    .filter(|candidate| {
                        let key = (
                            rel_path_string(&candidate.site.0.file),
                            candidate.site.0.range.start_byte,
                            candidate.site.0.range.end_byte,
                        );
                        let raw = selected_sinks.matching(&(key.0.clone(), key.1, key.2, None));
                        let mut matched = !raw.is_empty();
                        contributing_rows.extend(raw);
                        if let Some(target) = candidate
                            .site
                            .6
                            .as_ref()
                            .and_then(|target| target.target_id.clone())
                        {
                            let exact =
                                selected_sinks.matching(&(key.0, key.1, key.2, Some(target)));
                            matched |= !exact.is_empty();
                            contributing_rows.extend(exact);
                        }
                        matched
                    })
                    .map(|candidate| candidate.path),
            );
            let branches = contributing_rows
                .iter()
                .flat_map(|&index| {
                    selected[index]
                        .provenance
                        .branches
                        .iter()
                        .map(Vec::as_slice)
                })
                .collect::<Vec<_>>();
            let incomplete_provenance = contributing_rows
                .iter()
                .any(|&index| selected[index].provenance.incomplete);
            lift_projection_advisories(
                &mut diagnostics[sink_diagnostics.clone()],
                &branches,
                incomplete_provenance,
            );
        }

        evidence.canonicalize();
        evidence.paths.shrink_to_fit();
        // Candidate storage has been consumed. Replace its charge with the
        // complete owned row certificate, including final vector capacity/gaps.
        let retained_base = state
            .budget
            .retained_evidence_bytes
            .saturating_sub(candidate_bytes);
        while !evidence.paths.is_empty()
            && retained_base.saturating_add(evidence.retained_bytes())
                > limits.semantic.max_retained_bytes
        {
            evidence.paths.pop();
            evidence.paths.shrink_to_fit();
            evidence.truncated = true;
            evidence.add_gap(CallPathGap::ExecutionBudget);
        }
        state.budget.retained_evidence_bytes =
            retained_base.saturating_add(if evidence.paths.is_empty() {
                0
            } else {
                evidence.retained_bytes()
            });

        if evidence.coverage != CallPathCoverage::Complete || evidence.truncated {
            if coverage_incompleteness(&evidence)
                .execution_cause()
                .is_some()
            {
                state.mark_execution_dependent();
            }
            diagnostics.push(incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                coverage_incompleteness(&evidence),
                language_for_file(root.unit.source()).config_label(),
                brokk_bifrost_core::bounded_prose!(
                    "call-reachability coverage (caller depth {:?}): {:?}",
                    depth.map(std::num::NonZeroUsize::get),
                    evidence.coverage
                ),
                Vec::new(),
            ));
            truncated = true;
        }
        if evidence.paths.is_empty() {
            continue;
        }
        debug_assert!(evidence.validate());
        let mut expansion = pipeline_expansion(PipelineValue::Declaration(root));
        expansion.call_path_evidence = Some(evidence);
        let source_bytes = row.tracked_bytes;
        row.value = expansion.value;
        row.call_path_evidence = expansion.call_path_evidence;
        refresh_pipeline_row_bytes(&mut row);
        let retained = source_bytes.min(row.tracked_bytes);
        let extra = row.tracked_bytes - retained;
        let charge =
            reserve_query_bytes(&mut state.seed_cache, &mut reservation, extra).and_then(|()| {
                let transfer = retry_after_seed_eviction(&mut state.seed_cache, || {
                    source_reservation.move_charge_to(retained, &mut reservation)
                });
                if transfer.is_err() {
                    reservation.release(extra);
                }
                transfer
            });
        if let Err(exceeded) = charge {
            push_memory_budget_diagnostic(diagnostics, exceeded, "call_reachability");
            state.mark_execution_dependent();
            truncated = true;
            break;
        }
        source_reservation.release(source_bytes - retained);
        rows.push(row);
    }
    state.budget.retained_evidence_bytes = state
        .budget
        .retained_evidence_bytes
        .saturating_sub(membership_bytes);
    let sink_withholding = sink_selection
        .as_ref()
        .is_some_and(|selection| selection.has_withholding);
    let sink_gap = sink_selection
        .as_ref()
        .map_or(GapReceipt::NoGap, |selection| {
            selection.gap_receipt.clone().forget_file_attribution()
        });
    if let Some(selection) = sink_selection {
        consumed_coverage.merge(selection.consumed_coverage);
    }
    drop(source_reservation);
    let mut execution = PlanExecution::new(rows, truncated, reservation);
    execution.consumed_coverage = consumed_coverage;
    let operands_complete =
        matches!(source_gap, GapReceipt::NoGap) && matches!(sink_gap, GapReceipt::NoGap);
    let operand_gap = source_gap.union(sink_gap);
    if !matches!(operand_gap, GapReceipt::NoGap) {
        execution.gap_receipt = execution.gap_receipt.union(operand_gap);
        execution.gap_evidence = execution.gap_evidence.union(GapEvidence::unknown());
    }
    debug_assert!(!matches!(execution.gap_receipt, GapReceipt::NoGap) || operands_complete);
    execution.withholding.has_unmapped_withheld_rows = source_withholding || sink_withholding;
    if let Some(cap) = terminal_cap
        && execution.rows.len() > cap
    {
        execution.truncate_rows(cap);
        execution.mark_truncated();
    }
    if state
        .cancellation
        .is_some_and(CancellationToken::is_cancelled)
    {
        execution.mark_cancelled();
    }
    execution
}

#[cfg(test)]
mod selector_uncertainty_tests {
    use super::*;

    fn prepare_rust_for_test(workspace: &crate::analyzer::WorkspaceAnalyzer) {
        let token = crate::cancellation::CancellationToken::new();
        let outcome = workspace
            .ensure_resolution_for_languages(&[crate::analyzer::Language::Rust], &token, &token)
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: same-named nested methods must resolve to distinct exact roots"
    )]
    fn exact_nested_same_name_roots_are_distinct() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "class Nested { static void Sink() {} static void Go() { Sink(); } class Inner { static void Stop() {} static void Go() { Stop(); } } }";
        let project = InlineTestProject::with_language(Language::CSharp)
            .file("Nested.cs", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let file = ProjectFile::new(project.root(), "Nested.cs");
        let cancel = CancellationToken::default();
        let select = |needle: &str| {
            select_program_point(
                &workspace,
                &file,
                SourcePosition::ByteOffset(source.find(needle).unwrap()),
                SiteRole::Call,
                &cancel,
            )
            .expect("call selection")
        };
        let inner = select("Stop();");
        let outer = select("Sink();");
        let inner_root =
            exact_root_for_procedure(workspace.analyzer(), &file, inner.point.procedure())
                .expect("inner root");
        let outer_root =
            exact_root_for_procedure(workspace.analyzer(), &file, outer.point.procedure())
                .expect("outer root");
        assert_ne!(inner_root.identity, outer_root.identity);
        assert_ne!(inner_root.traversal_unit, outer_root.traversal_unit);
        assert!(!inner_root.is_subrange_root && !outer_root.is_subrange_root);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: unindexed same-named Rust local functions cannot impersonate an enclosing root"
    )]
    fn unindexed_rust_local_root_is_refused() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "fn inner_sink() {}\nfn outer_sink() {}\nfn outer() { fn outer() { inner_sink(); } outer_sink(); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        super::super::tests::ensure_test_semantic_ir(&workspace);
        let file = ProjectFile::new(project.root(), "src/lib.rs");
        let cancel = CancellationToken::default();
        let select = |needle: &str| {
            select_program_point(
                &workspace,
                &file,
                SourcePosition::ByteOffset(source.rfind(needle).unwrap()),
                SiteRole::Call,
                &cancel,
            )
            .expect("call selection")
        };
        let inner = select("inner_sink();");
        let outer = select("outer_sink();");
        assert!(
            exact_root_for_procedure(workspace.analyzer(), &file, inner.point.procedure())
                .is_none()
        );
        let root = exact_root_for_procedure(workspace.analyzer(), &file, outer.point.procedure())
            .expect("outer root");
        assert!(!root.is_subrange_root);
        let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{"sources":{"where":["src/lib.rs"],"match":{"kind":"callable"}},"sinks":{"where":["src/lib.rs"],"match":{"kind":"call"}}}})).unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let result = execute_exact_call_reachability_workspace(
            &workspace,
            &flow,
            &file,
            outer.point.procedure(),
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&cancel),
        )
        .expect("outer root executes");
        assert!(
            result
                .evidence
                .iter()
                .any(|row| row
                    .call_path_evidence
                    .as_ref()
                    .is_some_and(|e| e.paths.iter().any(|path| path
                        .edges
                        .iter()
                        .any(|edge| edge.call_site.byte_span.start
                            == source.rfind("outer_sink();").unwrap()))))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: synthetic module initializers cannot certify callable roots"
    )]
    fn exact_synthetic_module_root_is_refused() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "def sink():\n    pass\n\nsink()\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let file = ProjectFile::new(project.root(), "main.py");
        let selected = select_program_point(
            &workspace,
            &file,
            SourcePosition::ByteOffset(source.rfind("sink()").unwrap()),
            SiteRole::Call,
            &CancellationToken::default(),
        )
        .expect("module call");
        assert!(
            selected
                .point
                .procedure()
                .semantics()
                .properties()
                .is_synthetic
        );
        assert!(
            exact_root_for_procedure(workspace.analyzer(), &file, selected.point.procedure())
                .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: exact closure roots retain caller identity across direct and multi-hop paths"
    )]
    fn exact_go_closure_root_preserves_paths_and_excludes_decoys() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "package p\nfunc sink() {}\nfunc mid() { sink() }\nfunc outer() { sink(); two := func() { outer() }; _ = two }\nfunc run() { sink(); one := func() { sink(); mid() }; _ = one }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let file = ProjectFile::new(project.root(), "main.go");
        let cancel = CancellationToken::default();
        let select = |offset| {
            select_program_point(
                &workspace,
                &file,
                SourcePosition::ByteOffset(offset),
                SiteRole::Call,
                &cancel,
            )
            .expect("call selection")
        };
        let mid_offset = source.find("mid() }").unwrap();
        let outer_offset = source.find("func() { outer() }").unwrap() + "func() { ".len();
        let one = select(mid_offset);
        let two = select(outer_offset);
        let root1 = exact_root_for_procedure(workspace.analyzer(), &file, one.point.procedure())
            .expect("first closure root");
        let root2 = exact_root_for_procedure(workspace.analyzer(), &file, two.point.procedure())
            .expect("second closure root");
        assert!(root1.is_subrange_root && root2.is_subrange_root);
        assert_ne!(root1.identity, root2.identity);
        let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{"sources":{"where":["main.go"],"match":{"kind":"callable"}},"sinks":{"where":["main.go"],"match":{"kind":"call"}}}})).unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let run =
            |selected: &brokk_bifrost_analysis::program_point_selection::SelectedProgramPoint| {
                execute_exact_call_reachability_workspace(
                    &workspace,
                    &flow,
                    &file,
                    selected.point.procedure(),
                    &query,
                    CodeQueryExecutionLimits::default(),
                    Some(&cancel),
                )
                .expect("certified root")
            };
        let first = run(&one);
        let first_paths: Vec<_> = first
            .evidence
            .iter()
            .flat_map(|row| {
                row.call_path_evidence
                    .as_ref()
                    .into_iter()
                    .flat_map(|e| &e.paths)
            })
            .collect();
        let inside_sink = source.find("func() { sink()").unwrap() + "func() { ".len();
        let mid_sink = source.find("func mid() { sink()").unwrap() + "func mid() { ".len();
        let decoy = source.find("func run() { sink()").unwrap() + "func run() { ".len();
        assert!(first_paths.iter().any(|path| path.edges.len() == 1
            && path.edges.last().unwrap().call_site.byte_span.start == inside_sink));
        assert!(first_paths.iter().any(|path| path.edges.len() == 2
            && path.edges.last().unwrap().call_site.byte_span.start == mid_sink));
        assert!(
            !first_paths
                .iter()
                .any(|path| path.edges.last().unwrap().call_site.byte_span.start == decoy)
        );
        assert!(
            first_paths
                .iter()
                .all(|path| path.root_identity == root1.identity
                    && path.edges[0].caller == root1.identity)
        );
        let second = run(&two);
        let outer_sink = source.find("func outer() { sink()").unwrap() + "func outer() { ".len();
        assert!(
            second
                .evidence
                .iter()
                .flat_map(|row| row
                    .call_path_evidence
                    .as_ref()
                    .into_iter()
                    .flat_map(|e| &e.paths))
                .any(|path| path.edges.len() == 2
                    && path.edges[0].caller == root2.identity
                    && path.edges.last().unwrap().call_site.byte_span.start == outer_sink)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: a closure calling its enclosing function must retain the depth frontier"
    )]
    fn exact_closure_depth_frontier_includes_enclosing_function() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "package p\nfunc sink() {}\nfunc outer() { sink(); two := func() { outer() }; _ = two }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let file = ProjectFile::new(project.root(), "main.go");
        let cancel = CancellationToken::default();
        let offset = source.find("func() { outer()").unwrap() + "func() { ".len();
        let selected = select_program_point(
            &workspace,
            &file,
            SourcePosition::ByteOffset(offset),
            SiteRole::Call,
            &cancel,
        )
        .unwrap();
        let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{"sources":{"where":["main.go"],"match":{"kind":"callable"}},"sinks":{"where":["main.go"],"match":{"kind":"call","name":"sink"}},"depth":1}})).unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let result = execute_exact_call_reachability_workspace(
            &workspace,
            &flow,
            &file,
            selected.point.procedure(),
            &query,
            CodeQueryExecutionLimits::default(),
            Some(&cancel),
        )
        .expect("certified closure");
        assert!(
            matches!(
                result.result.completion(),
                CodeQueryCompletion::Incomplete { .. }
            ),
            "{result:?}"
        );
        assert!(
            result
                .evidence
                .iter()
                .flat_map(|row| row.call_path_evidence.iter())
                .all(|e| e.paths.is_empty()),
            "{result:?}"
        );
        assert_eq!(
            result.result.depth_bound_status,
            Some(DepthBoundStatus::Reached)
        );
        assert!(
            result
                .result
                .diagnostics
                .iter()
                .any(|d| d.message().contains("DepthBoundReached")),
            "{result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: exact nested closure root certification must be bounded and reuse one declaration index"
    )]
    fn exact_nested_closure_root_certification_budget() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "package p\nfunc sink() {}\nfunc outer() { f1 := func() { f2 := func() { sink() }; _ = f2 }; _ = f1 }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let file = ProjectFile::new(project.root(), "main.go");
        let cancel = CancellationToken::default();
        let selected = select_program_point(
            &workspace,
            &file,
            SourcePosition::ByteOffset(source.rfind("sink()").unwrap()),
            SiteRole::Call,
            &cancel,
        )
        .unwrap();
        let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{"sources":{"where":["main.go"],"match":{"kind":"callable"}},"sinks":{"where":["main.go"],"match":{"kind":"call"}}}})).unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let run = |limits| {
            execute_exact_call_reachability_workspace(
                &workspace,
                &flow,
                &file,
                selected.point.procedure(),
                &query,
                limits,
                Some(&cancel),
            )
            .expect("nested closure produces a result")
        };
        let small = run(CodeQueryExecutionLimits {
            max_fact_nodes: 1,
            ..Default::default()
        });
        assert!(
            matches!(
                small.result.completion(),
                CodeQueryCompletion::Incomplete { .. }
            ),
            "{small:?}"
        );
        assert!(
            small.result.truncated
                && small.result.diagnostics.iter().any(|d| d.code()
                    == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                    && d.incompleteness()
                        == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{small:?}"
        );
        assert!(
            !small.reuse.is_content(),
            "budget refusal must not be reusable: {small:?}"
        );
        let complete = run(CodeQueryExecutionLimits::default());
        assert_eq!(
            complete.result.completion(),
            CodeQueryCompletion::Complete,
            "{complete:?}"
        );
        assert!(
            complete
                .evidence
                .iter()
                .flat_map(|row| row.call_path_evidence.iter())
                .flat_map(|e| &e.paths)
                .any(|path| path
                    .edges
                    .iter()
                    .any(|edge| edge.call_site.byte_span.start == source.rfind("sink()").unwrap())),
            "{complete:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: root certification fact nodes must carry into traversal max_fact_nodes budget"
    )]
    fn exact_root_certification_charges_combined_fact_node_budget() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let mut origin_source = String::from("package p\n");
        for index in 0..25 {
            origin_source.push_str(&format!("func pad{index}() {{}}\n"));
        }
        origin_source.push_str("func outer() { f := func() { sink() }; _ = f }\n");
        let sink_source = "package p\nfunc leaf() {}\nfunc sink() { leaf() }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file("origin.go", &origin_source)
            .file("sink.go", sink_source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let origin_file = ProjectFile::new(project.root(), "origin.go");
        let cancel = CancellationToken::default();
        let selected = select_program_point(
            &workspace,
            &origin_file,
            SourcePosition::ByteOffset(origin_source.rfind("sink()").unwrap()),
            SiteRole::Call,
            &cancel,
        )
        .unwrap();
        let cert_nodes = exact_root_for_procedure(
            workspace.analyzer(),
            &origin_file,
            selected.point.procedure(),
        )
        .expect("closure origin certifies")
        .certification_fact_nodes;
        assert!(cert_nodes > 1, "certification must charge fact nodes");
        let cert_scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(
            workspace.analyzer(),
        );
        let at_cert_limits = CodeQueryExecutionLimits {
            max_fact_nodes: cert_nodes,
            ..Default::default()
        };
        assert!(matches!(
            certify_exact_root(
                workspace.analyzer(),
                &origin_file,
                selected.point.procedure(),
                at_cert_limits,
                Some(&cancel),
                &cert_scope,
            ),
            ExactRootCertification::Certified(root) if root.certification_fact_nodes == cert_nodes
        ));
        drop(cert_scope);
        let query = CodeQuery::from_json(&serde_json::json!({
            "call_reachability": {
                "sources": {"where": ["origin.go"], "match": {"kind": "callable"}},
                "sinks": {"where": ["sink.go"], "match": {"kind": "call"}}
            }
        }))
        .unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let run = |limits| {
            execute_exact_call_reachability_workspace(
                &workspace,
                &flow,
                &origin_file,
                selected.point.procedure(),
                &query,
                limits,
                Some(&cancel),
            )
            .expect("exact closure produces a result")
        };
        // Succeeding at 2 * cert_nodes - 1 proves traversal alone needs strictly
        // fewer than cert_nodes fact nodes, so both phases fit individually at
        // max_fact_nodes = cert_nodes while their combined work exceeds it.
        let combined_room = run(CodeQueryExecutionLimits {
            max_fact_nodes: cert_nodes * 2 - 1,
            ..Default::default()
        });
        assert_eq!(
            combined_room.result.completion(),
            CodeQueryCompletion::Complete,
            "{combined_room:?}"
        );
        assert!(
            combined_room
                .evidence
                .iter()
                .flat_map(|row| row.call_path_evidence.iter())
                .flat_map(|e| &e.paths)
                .any(|path| path
                    .edges
                    .iter()
                    .any(|edge| edge.call_site.byte_span.start
                        == sink_source.rfind("leaf()").unwrap())),
            "{combined_room:?}"
        );
        let combined_exceeded = run(at_cert_limits);
        assert!(
            matches!(
                combined_exceeded.result.completion(),
                CodeQueryCompletion::Incomplete { .. }
            ),
            "{combined_exceeded:?}"
        );
        assert!(
            combined_exceeded.result.truncated
                && combined_exceeded
                    .result
                    .diagnostics
                    .iter()
                    .any(|d| d.incompleteness()
                        == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{combined_exceeded:?}"
        );
        assert!(
            !combined_exceeded.reuse.is_content(),
            "combined budget refusal must not be reusable: {combined_exceeded:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20388: closure roots exclude enclosing call budgets and gaps"
    )]
    fn exact_closure_scopes_budget_and_incompleteness() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;
        let source = "package p\nfunc sink() {}\nfunc mid() { sink() }\nfunc noise() {}\nfunc decoy() {}\nfunc outer(cb func()) { cb(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); noise(); a := func() { mid() }; b := func() { decoy() }; _, _ = a, b }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file("main.go", source)
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let file = ProjectFile::new(project.root(), "main.go");
        let cancel = CancellationToken::default();
        let select = |needle: &str| {
            select_program_point(
                &workspace,
                &file,
                SourcePosition::ByteOffset(source.rfind(needle).unwrap()),
                SiteRole::Call,
                &cancel,
            )
            .unwrap()
        };
        let mid = select("mid() }");
        let decoy = select("decoy() }");
        let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{"sources":{"where":["main.go"],"match":{"kind":"callable"}},"sinks":{"where":["main.go"],"match":{"kind":"call"}}}})).unwrap();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let limits = CodeQueryExecutionLimits {
            max_call_answers: 12,
            ..Default::default()
        };
        let run =
            |point: &brokk_bifrost_analysis::program_point_selection::SelectedProgramPoint| {
                execute_exact_call_reachability_workspace(
                    &workspace,
                    &flow,
                    &file,
                    point.point.procedure(),
                    &query,
                    limits,
                    Some(&cancel),
                )
                .expect("certified closure")
            };
        let found = run(&mid);
        assert_eq!(
            found.result.completion(),
            CodeQueryCompletion::Complete,
            "{found:?}"
        );
        assert!(
            found
                .evidence
                .iter()
                .flat_map(|row| row.call_path_evidence.iter())
                .flat_map(|e| &e.paths)
                .any(|p| p.edges.len() == 2)
        );
        let clean = run(&decoy);
        assert_eq!(
            clean.result.completion(),
            CodeQueryCompletion::Complete,
            "{clean:?}"
        );
        let sink = source.find("func mid() { sink()").unwrap() + "func mid() { ".len();
        assert!(
            !clean
                .evidence
                .iter()
                .flat_map(|row| row.call_path_evidence.iter())
                .flat_map(|e| &e.paths)
                .any(|p| p
                    .edges
                    .last()
                    .is_some_and(|e| e.call_site.byte_span.start == sink))
        );
        cancel.cancel();
        let stopped = execute_exact_call_reachability_workspace(
            &workspace,
            &flow,
            &file,
            mid.point.procedure(),
            &query,
            limits,
            Some(&cancel),
        )
        .expect("cancelled result");
        assert_eq!(stopped.result.completion(), CodeQueryCompletion::Cancelled);

        std::fs::write(
            project.root().join("main.go"),
            format!("{source}// changed\n"),
        )
        .unwrap();
        let changed = project.workspace_analyzer(Default::default());
        let fresh = CancellationToken::default();
        let stale = execute_exact_call_reachability_workspace(
            &changed,
            &flow,
            &file,
            mid.point.procedure(),
            &query,
            limits,
            Some(&fresh),
        )
        .expect("stale origin reports incompleteness");
        assert!(
            matches!(
                stale.result.completion(),
                CodeQueryCompletion::Incomplete { .. }
            ),
            "{stale:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: path coverage lost provider causes beside a budget stop before normalization"
    )]
    fn call_path_keeps_every_call_producer_cause() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete as Read;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationDiagnosticPayload as Payload, CallRelationFailure,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let relation = CallRelationResult {
            diagnostics: vec![
                CallRelationDiagnostic::analysis_failed(
                    Payload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_call_resolution_incomplete".into(),
                        },
                    },
                    "caller".into(),
                    "native_call_resolution_incomplete".into(),
                )
                .with_read_causes(
                    vec![
                        Read::ProofStopped {
                            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget("receiver limit"),
                            scope: Read::GLOBAL_STOP,
                        },
                        Read::SemanticEvidenceUnavailable("unclassified provider gap".into()),
                    ],
                    &owner,
                ),
            ],
            ..Default::default()
        };
        let file = ProjectFile::new(std::env::temp_dir(), "causes.rs");
        let root = DeclarationValue::new(
            CodeUnit::new(
                file,
                crate::analyzer::CodeUnitType::Function,
                "caller",
                "caller",
            ),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let root_location = CallPathLocation {
            rel_path: "causes.rs".into(),
            byte_span: 0..1,
            display_range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
        };
        let mut semantic = None;
        let selection = SinkSelection {
            endpoints: SelectionEndpoints::Owned(Vec::new()),
            consumed_coverage: Default::default(),
            gap_receipt: GapReceipt::NoGap,
            truncated: false,
            has_withholding: false,
            diagnostics: 0..0,
            receipt: None,
            probe: None,
        };
        let mut coordinates = PipelineRenderCache::default();
        let mut projection = CallPathProjection {
            sources: Vec::new(),
            root_identity: root.unit.declaration_id().to_string(),
            is_subrange_root: false,
            root,
            root_location,
            semantic: &mut semantic,
            selected_sinks: &selection,
            reached: None,
            candidates: Vec::new(),
            evidence: CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            },
            candidate_bytes: 0,
            coordinates: &mut coordinates,
        };
        projection.observe_relation(&relation, false);
        assert_eq!(
            projection.evidence.operational_causes,
            [
                DiagnosticExecutionCause::Budget,
                DiagnosticExecutionCause::Provider
            ]
        );
        assert_eq!(
            projection.evidence.coverage,
            CallPathCoverage::Incomplete(vec![CallPathGap::RelationIncomplete])
        );
    }

    fn stopped_source_inventory(
        max_fact_nodes: usize,
        cancellation: Option<&CancellationToken>,
    ) -> (CallPathEvidence, Vec<CodeQueryDiagnostic>) {
        use super::super::tests::inline_project::InlineTestProject;
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "fn root() { leaf(); }\nfn leaf() {}\n")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        prepare_rust_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(project.root(), "src/lib.rs");
        let unit = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "root")
            .unwrap();
        let root = IndexedDeclarations::default().get(analyzer, &unit).unwrap();
        let mut coordinates = PipelineRenderCache::default();
        let root_location = location(analyzer, &file, root.range, &mut coordinates).unwrap();
        let selection = SinkSelection {
            endpoints: SelectionEndpoints::Owned(Vec::new()),
            consumed_coverage: Default::default(),
            gap_receipt: GapReceipt::NoGap,
            truncated: false,
            has_withholding: false,
            diagnostics: 0..0,
            receipt: None,
            probe: None,
        };
        let mut semantic = None;
        let mut projection = CallPathProjection {
            sources: Vec::new(),
            root_identity: root.unit.declaration_id().to_string(),
            is_subrange_root: false,
            root: root.clone(),
            root_location,
            semantic: &mut semantic,
            selected_sinks: &selection,
            reached: None,
            candidates: Vec::new(),
            candidate_bytes: 0,
            evidence: CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            },
            coordinates: &mut coordinates,
        };
        let mut diagnostics = Vec::new();
        // A previous operand may already have emitted the same stop. Global
        // diagnostic deduplication must not erase this operand's typed cause.
        if cancellation.is_some() {
            push_cancelled_diagnostic(&mut diagnostics);
        } else {
            push_spent_budget_diagnostic(
                &mut diagnostics,
                &CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits {
                    max_fact_nodes,
                    ..Default::default()
                },
                2,
            );
        }
        let sites = projection.visit(
            analyzer,
            &root,
            &[],
            &mut CallTraversalCache::default(),
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits {
                max_fact_nodes,
                ..Default::default()
            },
            cancellation,
            &mut diagnostics,
        );
        assert!(sites.is_empty());
        (projection.evidence, diagnostics)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12472: metered source inventory erased its fact-node budget stop into a parse failure"
    )]
    fn source_inventory_budget_stop_preserves_cause() {
        let (evidence, diagnostics) = stopped_source_inventory(0, None);
        assert_eq!(
            coverage_incompleteness(&evidence),
            Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.incompleteness.execution_cause()
                    == Some(DiagnosticExecutionCause::Budget))
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12472: metered source inventory erased cancellation into a parse failure"
    )]
    fn source_inventory_cancellation_preserves_cause() {
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let (evidence, diagnostics) = stopped_source_inventory(usize::MAX, Some(&cancellation));
        assert_eq!(
            coverage_incompleteness(&evidence),
            Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)
        );
        assert!(diagnostics.iter().any(
            |d| d.incompleteness.execution_cause() == Some(DiagnosticExecutionCause::Cancelled)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12410: semantic call-path gaps were relabeled as execution budget refusals"
    )]
    fn traversal_gap_preserves_content_and_actual_execution_stops() {
        use brokk_bifrost_core::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
        let location = CallPathLocation {
            rel_path: "app.rs".into(),
            byte_span: 0..1,
            display_range: CodeQueryRange {
                start_line: 1,
                start_column: 1,
                end_line: 1,
                end_column: 2,
            },
        };
        let paths = vec![StaticCallPath {
            source: CallPathSource {
                location: location.clone(),
                identity: "source".into(),
                expansion_origin: None,
            },
            primary_root: location.clone(),
            root_identity: "root".into(),
            edges: vec![CallPathEdge {
                caller: "root".into(),
                call_site: location,
                static_target: "sink".into(),
                proof: StaticCallProof::DirectDeclaration,
                via_closure: None,
            }],
        }];
        let mut evidence = CallPathEvidence {
            paths: paths.clone(),
            coverage: CallPathCoverage::Incomplete(vec![CallPathGap::UncertifiedDispatch]),
            operational_causes: vec![DiagnosticExecutionCause::Provider],
            truncated: false,
        };
        let diagnostic = |evidence: &CallPathEvidence| {
            incomplete_diagnostic(
                CodeQueryDiagnosticCode::SemanticResultsOmitted,
                coverage_incompleteness(evidence),
                "rust",
                brokk_bifrost_core::bounded_prose!(
                    "call-reachability coverage: {:?}",
                    evidence.coverage
                ),
                Vec::new(),
            )
        };
        for gap in [
            CallPathGap::UnreadableOwner,
            CallPathGap::UncertifiedDispatch,
            CallPathGap::ExternalBodyUnavailable,
            CallPathGap::MissingExpansionProvenance,
            CallPathGap::RelationIncomplete,
        ] {
            let mut gap_evidence = CallPathEvidence {
                paths: paths.clone(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            };
            gap_evidence.add_gap(gap);
            assert_eq!(
                coverage_incompleteness(&gap_evidence),
                Incompleteness::Operational(DiagnosticExecutionCause::Provider)
            );
            gap_evidence.add_depth_bound(std::num::NonZeroUsize::MIN);
            assert_eq!(
                coverage_incompleteness(&gap_evidence),
                Incompleteness::Operational(DiagnosticExecutionCause::Provider)
            );
            let encoded = serde_json::to_string(&gap_evidence).unwrap();
            assert_eq!(
                serde_json::from_str::<CallPathEvidence>(&encoded).unwrap(),
                gap_evidence
            );
        }
        let mut bounded = CallPathEvidence {
            paths: paths.clone(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        bounded.add_depth_bound(std::num::NonZeroUsize::MIN);
        assert_eq!(coverage_incompleteness(&bounded), Incompleteness::Content);
        bounded.add_caused_gap(
            CallPathGap::UnreadableOwner,
            DiagnosticExecutionCause::Snapshot,
        );
        assert_eq!(
            coverage_incompleteness(&bounded),
            Incompleteness::Operational(DiagnosticExecutionCause::Snapshot)
        );
        let content = diagnostic(&evidence);
        assert_eq!(
            content.incompleteness,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider)
        );
        assert_ne!(content.reuse_verdict(), ReuseVerdict::Content);
        evidence.add_gap(CallPathGap::ExecutionBudget);
        let budget = diagnostic(&evidence);
        assert_eq!(
            budget.incompleteness.execution_cause(),
            Some(DiagnosticExecutionCause::Budget)
        );
        assert_ne!(budget.reuse_verdict(), ReuseVerdict::Content);
        evidence.add_gap(CallPathGap::Cancelled);
        let cancelled = diagnostic(&evidence);
        assert_eq!(
            cancelled.incompleteness.execution_cause(),
            Some(DiagnosticExecutionCause::Cancelled)
        );
        assert_ne!(cancelled.reuse_verdict(), ReuseVerdict::Content);
        evidence.add_operational_cause(DiagnosticExecutionCause::Provider);
        let mut merged = bounded;
        merged.merge(evidence.clone());
        assert_eq!(
            merged.operational_causes,
            vec![
                DiagnosticExecutionCause::Cancelled,
                DiagnosticExecutionCause::Budget,
                DiagnosticExecutionCause::Snapshot,
                DiagnosticExecutionCause::Provider
            ]
        );
        assert_eq!(
            serde_json::from_str::<CallPathEvidence>(&serde_json::to_string(&merged).unwrap())
                .unwrap(),
            merged
        );
    }

    #[test]
    fn selected_sink_branch_advisories_survive_root_projection() {
        let diagnostic = |branch, impact| {
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous,
                impact,
                branch,
                language: "rust",
                message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "sink predicate uncertainty",
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            })
        };
        let mut diagnostics = vec![
            diagnostic(vec![0], CodeQueryDiagnosticImpact::Advisory),
            diagnostic(vec![1], CodeQueryDiagnosticImpact::Advisory),
            diagnostic(vec![1, 2], CodeQueryDiagnosticImpact::Advisory),
            diagnostic(vec![1, 3], CodeQueryDiagnosticImpact::Advisory),
            diagnostic(vec![1], CodeQueryDiagnosticImpact::Incomplete),
        ];
        lift_projection_advisories(&mut diagnostics, &[&[1, 2]], false);
        assert_eq!(
            diagnostics
                .iter()
                .map(|diagnostic| diagnostic.branch.as_slice())
                .collect::<Vec<_>>(),
            vec![&[0][..], &[][..], &[][..], &[1, 3][..], &[1][..]]
        );
        let mut no_contribution = vec![diagnostic(vec![1], CodeQueryDiagnosticImpact::Advisory)];
        lift_projection_advisories(&mut no_contribution, &[], false);
        assert_eq!(no_contribution[0].branch, vec![1]);
        // If selected provenance was clipped, uncertainty cannot be discharged
        // merely because its exact internal branch is no longer retained.
        lift_projection_advisories(&mut no_contribution, &[], true);
        assert!(no_contribution[0].branch.is_empty());
    }

    /// Declarations for `sync.RWMutex` (concrete) and `io.Closer` (interface).
    fn activate_go_promotion_models(workspace: &crate::analyzer::WorkspaceAnalyzer) {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            HostActivationContext, SEMANTIC_MODEL_SCHEMA_VERSION, SemanticModelActivationEvidence,
            SemanticModelActivationRequest, SemanticModelRuntimeLimits,
        };
        use serde_json::json;
        let locator =
            |symbol: &str| json!({"kind":"artifact", "path":"synthetic/go.go", "symbol":symbol});
        let package = |name: &str| {
            json!({"id":name, "name":name, "type_kind":"module", "visibility":"public",
                "aliases":[name], "locator":locator(name)})
        };
        let ty = |id: &str, name: &str, kind: &str| {
            json!({"id":id, "name":name, "type_kind":kind, "visibility":"public",
                "locator":locator(name)})
        };
        let method = |id: &str, owner: &str, name: &str, symbol: &str, pointer: bool| {
            json!({"id":id, "owner":owner, "name":name, "member_kind":"method",
                "visibility":"public", "callable_family_complete":true, "is_static":false,
                "receiver":{"pointer":pointer}, "signature":{"parameters":[]},
                "locator":locator(symbol)})
        };
        let pack = json!({
            "schema_version":SEMANTIC_MODEL_SCHEMA_VERSION,
            "pack_id":"test.go-promotion", "version":"1.0.0",
            "producer":{"name":"bifrost-rql-test", "version":"1.0.0"},
            "language":"go", "ecosystem":"go-module", "compatibility":{},
            "provenance":{"source":"test:go-promotion"}, "license":"MIT",
            "completeness":"complete",
            "safety":{"generated_code_only":false, "review_required":false},
            "shards":[{"id":"declarations", "activation":[{}], "payload":{
                "kind":"declaration_facts",
                "types":[
                    package("sync"),
                    package("io"),
                    ty("rwmutex", "sync.RWMutex", "struct"),
                    ty("closer", "io.Closer", "interface"),
                ],
                "members":[
                    method("rlock", "rwmutex", "RLock", "sync.RWMutex.RLock", true),
                    method("close", "closer", "Close", "io.Closer.Close", false),
                ],
            }}],
        });
        brokk_bifrost_analysis::analyzer::usages::test_support::activate_semantic_pack(
            workspace.analyzer(),
            "test:go-promotion",
            pack.to_string().as_bytes(),
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "go".into(),
                    ecosystem: "go-module".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22680: predeclared functions, promoted external methods and invoked literals left Go callees and call paths incomplete"
    )]
    fn go_outgoing_calls_are_complete_only_with_a_proven_target() {
        use super::super::tests::inline_project::InlineTestProject;
        use CallPathGap::{ExternalBodyUnavailable, RelationIncomplete, UncertifiedDispatch};
        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;

        let complete = &[][..];
        let open = &[UncertifiedDispatch, RelationIncomplete][..];
        // The external body stays a reported boundary, as it does for the
        // direct call.
        let external = &[ExternalBodyUnavailable][..];
        // The name of a package, its declarations, and for its `Case` function:
        // the callees, the call-path gaps and some of the reached calls. A small
        // package per case keeps each query small.
        let cases = [
            (
                "builtins",
                r#"func Case(xs []int, m map[string]int, ch chan int) {
	mark()
	ys := make([]int, len(xs), cap(xs))
	ys = append(ys, helper())
	copy(ys, xs)
	_ = new(int)
	delete(m, "a")
	clear(m)
	_ = min(1, max(1, 2))
	_ = real(complex(1, 2)) + imag(complex(1, 2))
	print("a")
	println("b")
	close(ch)
	_ = recover()
	_ = (len)(xs)
	defer panic("x")
}"#,
                "mark helper",
                complete,
                &[
                    "append(ys, helper())",
                    "helper()",
                    "(len)(xs)",
                    "panic(\"x\")",
                ][..],
            ),
            // A local variable may reuse a predeclared name.
            (
                "local_shadow",
                "func Case(xs []int) { mark(); len := func(a []int) int { return helper() }; _ = len(xs) }",
                "mark helper",
                open,
                &["helper()"][..],
            ),
            // So may a package function.
            (
                "package_shadow",
                r#"func len(a []int) int { return helper() }
func Case(xs []int) { mark(); _ = len(xs) }"#,
                "mark len",
                complete,
                &["len(xs)", "helper()"][..],
            ),
            // The imported package is unavailable, so an exported name is unknown.
            (
                "dot_import",
                r#"import . "example.com/missing"
func Case() { mark(); Exported(); helper() }"#,
                "mark helper",
                open,
                &["helper()"][..],
            ),
            // A dot import declares exported names only, so it cannot hide `len`.
            (
                "dot_import_builtin",
                r#"import . "example.com/missing"
func Case(xs []int) { mark(); _ = len(xs); helper() }"#,
                "mark helper",
                complete,
                &["len(xs)", "helper()"][..],
            ),
            (
                "direct",
                r#"import "sync"
type plain struct{ mu sync.RWMutex }
func Case(s *plain) { mark(); s.mu.RLock(); helper() }"#,
                "mark helper",
                external,
                &["s.mu.RLock()", "helper()"][..],
            ),
            (
                "promoted",
                r#"import "sync"
type stripe struct{ sync.RWMutex }
func Case(s []stripe, i int) { mark(); s[i].RLock(); helper() }"#,
                "mark helper",
                external,
                &["s[i].RLock()", "helper()"][..],
            ),
            (
                "promoted_twice",
                r#"import "sync"
type stripe struct{ sync.RWMutex }
type nested struct{ stripe }
func Case(s *nested) { mark(); s.RLock(); helper() }"#,
                "mark helper",
                external,
                &["s.RLock()", "helper()"][..],
            ),
            // An interface method may run any implementation.
            (
                "promoted_interface",
                r#"import "io"
type wrapped struct{ io.Closer }
func Case(s wrapped) { mark(); s.Close(); helper() }"#,
                "mark helper",
                open,
                &["helper()"][..],
            ),
            // Two exits run the deferred literal.
            (
                "deferred",
                r#"func Case(n int) {
	mark()
	defer func() { helper() }()
	if n > 0 {
		return
	}
	panic("x")
}"#,
                "mark helper",
                complete,
                &["func() { helper() }()", "helper()"][..],
            ),
            (
                "spawned",
                "func Case() { mark(); go func() { helper() }() }",
                "mark helper",
                complete,
                &["func() { helper() }()", "helper()"][..],
            ),
            (
                "spawned_named",
                "func Case() { mark(); go helper() }",
                "mark helper",
                complete,
                &["helper()"][..],
            ),
            (
                "spawned_after_comment",
                "func Case() { mark(); go /* later */ helper() }",
                "mark helper",
                complete,
                &["helper()"][..],
            ),
            (
                "literal_after_comment",
                "func Case() { mark(); (/* now */ func() { helper() })() }",
                "mark helper",
                complete,
                &["(/* now */ func() { helper() })()", "helper()"][..],
            ),
            (
                "spawned_value",
                "func Case(f func()) { mark(); go f(); helper() }",
                "mark helper",
                open,
                &["helper()"][..],
            ),
            (
                "immediate",
                "func Case() { mark(); func() { helper() }() }",
                "mark helper",
                complete,
                &["func() { helper() }()", "helper()"][..],
            ),
            (
                "parenthesized",
                "func Case() { mark(); (func() { helper() })() }",
                "mark helper",
                complete,
                &["(func() { helper() })()", "helper()"][..],
            ),
            (
                "nested_literal",
                r#"func Case() { mark(); defer func() { func() { _ = len("a"); helper() }() }() }"#,
                "mark helper",
                complete,
                &["len(\"a\")", "helper()"][..],
            ),
            (
                "literal_parameter",
                "func Case(f func()) { mark(); defer func(g func()) { g() }(f); helper() }",
                "mark helper",
                open,
                &["func(g func()) { g() }(f)", "helper()"][..],
            ),
            (
                "indirect",
                "func Case(f func()) { mark(); f(); helper() }",
                "mark helper",
                open,
                &["helper()"][..],
            ),
            // The second call runs the first call's result, not the literal.
            (
                "curried",
                "func Case() { mark(); func() func() { helper(); return mark }()() }",
                "mark helper",
                open,
                &["helper()"][..],
            ),
        ];
        // Imports come first in a Go file, so the shared functions come last.
        let source_of = |name: &str, declarations: &str| {
            format!(
                "package {name}\n\n{declarations}\n\nfunc mark() {{}}\nfunc helper() int {{ return 1 }}\n"
            )
        };
        let mut project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n");
        for (name, declarations, ..) in cases {
            project = project.file(format!("{name}/case.go"), source_of(name, declarations));
        }
        let project = project.build();
        let workspace = project.certified_workspace_analyzer(Default::default());
        activate_go_promotion_models(&workspace);
        let cancel = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();

        let callees = |path: &str| {
            let query = CodeQuery::from_json(&serde_json::json!({
                "where":[path], "match":{"kind":"callable", "name":"Case"},
                "steps":[{"op":"enclosing_decl"}, {"op":"callees"}], "result_detail":"full"
            }))
            .unwrap();
            let result = execute_workspace(&workspace, &flow, &query);
            let names = result
                .results
                .iter()
                .map(|item| match &item.value {
                    CodeQueryResultValue::Declaration { value } => value
                        .fq_name
                        .rsplit('.')
                        .next()
                        .expect("a declaration has a name")
                        .to_owned(),
                    other => panic!("callees returns declarations: {other:?}"),
                })
                .collect::<Vec<_>>();
            (
                names,
                result.completion() == CodeQueryCompletion::Complete,
                format!("{:?}", result.diagnostics),
            )
        };
        let call_path = |path: &str, source: &str, sink: &str| {
            let file = ProjectFile::new(project.root(), path);
            let caller_start = source.find("func Case(").unwrap();
            let selected = select_program_point(
                &workspace,
                &file,
                SourcePosition::ByteOffset(
                    caller_start + source[caller_start..].find("mark()").unwrap(),
                ),
                SiteRole::Call,
                &cancel,
            )
            .expect("call selection");
            let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{
                "sources":{"where":[path], "match":{"kind":"callable"}},
                "sinks":{"where":[path], "match":{"kind":sink}}
            }}))
            .unwrap();
            let result = execute_exact_call_reachability_workspace(
                &workspace,
                &flow,
                &file,
                selected.point.procedure(),
                &query,
                CodeQueryExecutionLimits::default(),
                Some(&cancel),
            )
            .expect("certified root");
            let evidence = result
                .evidence
                .iter()
                .filter_map(|row| row.call_path_evidence.as_ref())
                .collect::<Vec<_>>();
            let mut gaps = evidence
                .iter()
                .flat_map(|evidence| match &evidence.coverage {
                    CallPathCoverage::Complete => Vec::new(),
                    CallPathCoverage::Incomplete(gaps) => gaps.clone(),
                })
                .collect::<Vec<_>>();
            gaps.sort_unstable();
            gaps.dedup();
            let mut reached = evidence
                .iter()
                .flat_map(|evidence| &evidence.paths)
                .map(|path| {
                    let last = path.edges.last().expect("a path ends at its sink");
                    source[last.call_site.byte_span.clone()].to_owned()
                })
                .collect::<Vec<_>>();
            reached.sort();
            reached.dedup();
            assert_eq!(
                gaps.is_empty(),
                result.result.completion() == CodeQueryCompletion::Complete,
                "{path}: {result:?}"
            );
            (gaps, reached)
        };

        for (name, declarations, expected_callees, expected_gaps, expected_sites) in cases {
            let path = format!("{name}/case.go");
            let source = source_of(name, declarations);
            let (names, callees_complete, diagnostics) = callees(&path);
            assert_eq!(names.join(" "), expected_callees, "{name}: {diagnostics}");
            assert_eq!(
                callees_complete,
                expected_gaps != open,
                "{name}: {diagnostics}"
            );
            let (gaps, reached) = call_path(&path, &source, "call");
            assert_eq!(gaps, expected_gaps, "{name}: {reached:?}");
            for site in expected_sites {
                assert!(
                    reached.iter().any(|call| call == site),
                    "{name}: {site} in {reached:?}"
                );
            }
        }
        // A sink can also name the statement that starts the call.
        for (name, statement) in [
            ("spawned", "go func() { helper() }()"),
            ("spawned_named", "go helper()"),
            ("spawned_after_comment", "go /* later */ helper()"),
        ] {
            let (_, declarations, ..) = cases.iter().find(|case| case.0 == name).unwrap();
            let source = source_of(name, declarations);
            let (gaps, reached) =
                call_path(&format!("{name}/case.go"), &source, "concurrent_spawn");
            assert_eq!(gaps, [], "{name}");
            assert_eq!(reached, [statement], "{name}");
        }
    }

    #[test]
    fn go_evidence_is_withheld_when_the_request_is_cancelled_at_the_last_site() {
        use super::super::tests::inline_project::InlineTestProject;
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file(
                "main.go",
                "package p\nfunc Predeclared() { println() }\nfunc Literal() { func() {}() }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        super::super::tests::ensure_test_semantic_ir(&workspace);
        let analyzer = workspace.analyzer();
        let run = |name: &str, cancel_after_dispatch: bool| {
            let unit = analyzer
                .get_declarations(&ProjectFile::new(project.root(), "main.go"))
                .into_iter()
                .find(|unit| unit.identifier() == name)
                .expect("function declaration");
            let range = analyzer.ranges_of(&unit)[0];
            let cancel = CancellationToken::default();
            let hook = cancel.clone();
            let _scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            let (sites, completion) =
                super::super::relations::with_after_source_dispatch_hook_for_test(
                    move || {
                        if cancel_after_dispatch {
                            hook.cancel();
                        }
                    },
                    || {
                        super::super::relations::source_call_site_expansions(
                            analyzer,
                            &DeclarationValue::new(unit, range),
                            &CallSiteTraversalFilter::default(),
                            &mut CallTraversalCache::default(),
                            &mut CodeQueryExecutionBudget::default(),
                            CodeQueryExecutionLimits::default(),
                            usize::MAX,
                            Some(&cancel),
                            &mut Vec::new(),
                            &mut Some(semantic::SemanticQueryContext::new(
                                &workspace,
                                Some(&cancel),
                                CodeQuerySemanticLimits::default(),
                            )),
                            super::super::relations::SourceCallInventoryMode::Reachability,
                            None,
                        )
                    },
                );
            let [site] = sites.as_slice() else {
                panic!("{name}: one call site: {}", sites.len());
            };
            let PipelineValue::CallSite(site) = &site.value else {
                panic!("{name}: a call site");
            };
            let proof = site.6.as_ref().and_then(|target| target.static_proof);
            (proof, completion)
        };
        for name in ["Predeclared", "Literal"] {
            assert_eq!(
                run(name, false),
                (Some(StaticCallProof::DirectDeclaration), Ok(())),
                "{name}"
            );
            assert_eq!(
                run(name, true),
                (None, Err(vec![DiagnosticExecutionCause::Cancelled])),
                "{name}"
            );
        }
    }

    #[test]
    fn go_conversion_evidence_is_withheld_when_the_request_is_cancelled_at_the_last_site() {
        use super::super::tests::inline_project::InlineTestProject;
        let project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file(
                "main.go",
                "package p\ntype MyType int\nfunc Basic(x int) { _ = int(x) }\nfunc Named(x int) { _ = MyType(x) }\nfunc Generic[T ~int](x int) { _ = T(x) }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        super::super::tests::ensure_test_semantic_ir(&workspace);
        let analyzer = workspace.analyzer();
        let run = |name: &str, cancel_after_dispatch: bool| {
            let unit = analyzer
                .get_declarations(&ProjectFile::new(project.root(), "main.go"))
                .into_iter()
                .find(|unit| unit.identifier() == name)
                .expect("function declaration");
            let range = analyzer.ranges_of(&unit)[0];
            let cancel = CancellationToken::default();
            let hook = cancel.clone();
            let _scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
            let (sites, completion) =
                super::super::relations::with_after_source_dispatch_hook_for_test(
                    move || {
                        if cancel_after_dispatch {
                            hook.cancel();
                        }
                    },
                    || {
                        super::super::relations::source_call_site_expansions(
                            analyzer,
                            &DeclarationValue::new(unit, range),
                            &CallSiteTraversalFilter::default(),
                            &mut CallTraversalCache::default(),
                            &mut CodeQueryExecutionBudget::default(),
                            CodeQueryExecutionLimits::default(),
                            usize::MAX,
                            Some(&cancel),
                            &mut Vec::new(),
                            &mut Some(semantic::SemanticQueryContext::new(
                                &workspace,
                                Some(&cancel),
                                CodeQuerySemanticLimits::default(),
                            )),
                            super::super::relations::SourceCallInventoryMode::Reachability,
                            None,
                        )
                    },
                );
            let [site] = sites.as_slice() else {
                panic!("{name}: one call site: {}", sites.len());
            };
            let PipelineValue::CallSite(site) = &site.value else {
                panic!("{name}: a call site");
            };
            let proof = site.6.as_ref().and_then(|target| target.static_proof);
            (proof, completion)
        };
        for name in ["Basic", "Named", "Generic"] {
            assert_eq!(
                run(name, false),
                (Some(StaticCallProof::DirectDeclaration), Ok(())),
                "{name}"
            );
            assert_eq!(
                run(name, true),
                (None, Err(vec![DiagnosticExecutionCause::Cancelled])),
                "{name}"
            );
        }
    }

    #[test]
    fn go_conversion_paths() {
        use super::super::tests::inline_project::InlineTestProject;

        use brokk_bifrost_analysis::program_point_selection::{
            SourcePosition, select_program_point,
        };
        use brokk_bifrost_analysis::site_context::SiteRole;

        let cases = [
            ("builtin", "func Case()", "_ = int(helper())", true),
            ("unsigned", "func Case()", "_ = uint64(helper())", true),
            (
                "defined",
                "type MyType int\nfunc Case()",
                "_ = MyType(helper())",
                true,
            ),
            (
                "qualified",
                "import \"example.com/p/pkg\"\nfunc Case()",
                "_ = pkg.MyType(helper())",
                true,
            ),
            (
                "alias",
                "type MyAlias = int\nfunc Case()",
                "_ = MyAlias(helper())",
                true,
            ),
            ("generic", "func Case[T ~int]()", "_ = T(helper())", true),
            (
                "local",
                "func Case(fn func(int32))",
                "int := fn; int(helper())",
                false,
            ),
            (
                "external",
                "import \"example.com/missing/ext\"\nfunc Case()",
                "ext.Widget(helper())",
                false,
            ),
            ("indirect", "func Case(f func())", "f(); helper()", false),
            (
                "curried",
                "func Case(f func() func())",
                "f()(); helper()",
                false,
            ),
            (
                "method",
                "func Case(i interface{ M() })",
                "i.M(); helper()",
                false,
            ),
            (
                "shadow",
                "func int(f func()) { helper(); f() }\nfunc Case()",
                "int(func() {})",
                false,
            ),
        ];
        let mut project = InlineTestProject::with_language(Language::Go)
            .file("go.mod", "module example.com/p\n\ngo 1.22\n")
            .file("pkg/t.go", "package pkg\ntype MyType int\n");
        let mut fixtures = Vec::new();
        for (name, header, body, complete) in cases {
            let path = format!("{name}/case.go");
            let source = format!(
                "package {name}\n{header} {{ mark(); {body} }}\nfunc helper() int32 {{ return 1 }}\nfunc mark() {{}}\n"
            );
            project = project.file(&path, &source);
            fixtures.push((path, source, complete));
        }
        let project = project.build();
        let workspace = project.workspace_analyzer(Default::default());
        super::super::tests::ensure_test_semantic_ir(&workspace);
        let cancel = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut failures = Vec::new();
        for (path, source, complete) in fixtures {
            let path = path.as_str();
            let file = ProjectFile::new(project.root(), path);
            let caller_start = source.find("func Case").unwrap();
            let selected = select_program_point(
                &workspace,
                &file,
                SourcePosition::ByteOffset(
                    caller_start + source[caller_start..].find("mark()").unwrap(),
                ),
                SiteRole::Call,
                &cancel,
            )
            .expect("call selection");
            let query = CodeQuery::from_json(&serde_json::json!({"call_reachability":{
                "sources":{"where":[path], "match":{"kind":"callable"}},
                "sinks":{"where":[path], "match":{"kind":"call"}}
            }}))
            .unwrap();
            let result = execute_exact_call_reachability_workspace(
                &workspace,
                &flow,
                &file,
                selected.point.procedure(),
                &query,
                CodeQueryExecutionLimits::default(),
                Some(&cancel),
            )
            .expect("certified root");
            let evidence = result
                .evidence
                .iter()
                .filter_map(|row| row.call_path_evidence.as_ref())
                .collect::<Vec<_>>();
            let reached = evidence.iter().flat_map(|row| &row.paths).any(|path| {
                let last = path.edges.last().unwrap();
                &source[last.call_site.byte_span.clone()] == "helper()"
            });
            let coverage = evidence.iter().map(|row| &row.coverage).collect::<Vec<_>>();
            let expected = coverage.iter().any(|coverage| match coverage {
                CallPathCoverage::Complete => complete,
                CallPathCoverage::Incomplete(gaps) => {
                    !complete && gaps.contains(&CallPathGap::UncertifiedDispatch)
                }
            });
            if !reached
                || !expected
                || (result.result.completion() == CodeQueryCompletion::Complete) != complete
            {
                failures.push(format!(
                    "{path} reached={reached} expected complete={complete} got {coverage:?}"
                ));
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }
}
