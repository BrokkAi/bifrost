//! JVM grammar and source authority for the shared incoming-call projection.
//! Test-support JVM incoming-call projection from selected inverse rows.
//!
//! The inverse resolver owns target identity, including overload selection.
//! This module only recognizes call syntax at those already-confirmed sites;
//! per-language grammar lives in `super::call_relation_hooks`.
//!
//! Diagnostic payloads keep their pre-cutover `Java*` names and messages:
//! language-neutral payload naming is a separate later change, and Java
//! answers (including digests over payload facts) stay identical.

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationDiagnosticPayload, CallRelationFailure, LocatedCallRelationDiagnostic,
};

use super::call_relation_hooks::{
    CallerTree, accepts_invocation, caller_language_has_hook, parse_caller_tree,
    unenumerable_dispatch,
};
use super::reverse_hooks::{JvmReverseLanguageHooks, jvm_reverse_hooks_for};
use super::selected_reverse::{
    JvmSelectedInverseResolution, JvmSelectedReverseOutcome, jvm_selected_inverse_detailed_for,
};

use crate::analyzer::java::JavaAnalyzer;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::ReverseReferenceExecutionContext;
use brokk_bifrost_core::analyzer::model::ProcedureKind;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionReferenceExecutionDisposition;

use brokk_bifrost_core::analyzer::common::{language_for_file, language_for_target};

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;

use brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticCode;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationProvider;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationResult;
use brokk_bifrost_analysis::analyzer::usages::call_relations::CallerInventoryCoverage;

use brokk_bifrost_analysis::analyzer::usages::call_relations::native_incoming_preflight;

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSiteSyntax;

use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceEdgeRow;
use brokk_bifrost_analysis::analyzer::usages::native_incoming::{
    IncomingCallProjection, IncomingFile, IncomingFileBudget, IncomingProjectionIssue,
    finish_incoming_sites, project_selected_incoming, structural_incoming_caller,
};

/// Native JVM incoming calls, kept outside production dispatch.
pub struct JvmNativeCallRelations;

/// Pre-cutover name for [`JvmNativeCallRelations`]; a re-export keeps the
/// unit-struct constructor usable under the Java name.
pub use self::JvmNativeCallRelations as JavaNativeCallRelations;

impl CallRelationProvider for JvmNativeCallRelations {
    fn proof_authority(&self) -> UsageProofAuthority {
        UsageProofAuthority::Native
    }

    fn incoming(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        let cancellation = cancellation.cloned().unwrap_or_default();
        // Cancellation first, exactly like the shared preflight: an
        // already-cancelled request must not resolve analyzers or load
        // source (the admission probe below reads metadata only).
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        let budget_diagnostic = || {
            diagnostic(
                CallRelationDiagnosticCode::BudgetExhausted,
                CallRelationDiagnosticPayload::JavaIncomingBudget {
                    target: target.fq_name().to_string(),
                },
                target.fq_name().to_string(),
                "native_call_budget_exhausted",
            )
        };
        // A Scala source-backed primary constructor is a synthetic unit,
        // which the shared preflight rejects outright. Admit exactly that
        // one shape, budget first: the shared preflight runs on a
        // non-synthetic proxy of the same unit before any analyzer lookup
        // (admission reads is_analyzed/declarations, which can reparse
        // dirty source, and must not happen under a refused scan grant),
        // so cancellation/budget handling stays the shared function's,
        // not a replica. The proxy is used only inside the preflight
        // unit check; the budget diagnostic still names the real target.
        // Only a pure-shape target (no analyzer reads) takes the proxy;
        // every other target keeps the shared preflight verbatim.
        let synthetic_scala_callable = language_for_target(target) == Language::Scala
            && target.is_synthetic()
            && target.is_callable();
        let proxy = target.with_synthetic(false);
        let preflight_target = if synthetic_scala_callable {
            &proxy
        } else {
            target
        };
        let preflight =
            native_incoming_preflight(preflight_target, limits, &cancellation, budget_diagnostic);
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        if let Some(result) = preflight {
            return result;
        }
        if synthetic_scala_callable {
            let admitted = jvm_reverse_hooks_for(Language::Scala)
                .and_then(|hooks| hooks.target_analyzer(analyzer))
                .is_some_and(|delegate| admits_scala_primary_constructor(delegate, target));
            if cancellation.is_cancelled() {
                return cancelled_result();
            }
            if !admitted {
                // The shared preflight rejects the real synthetic unit.
                return CallRelationResult {
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    proof_authority: UsageProofAuthority::Native,
                    ..CallRelationResult::default()
                };
            }
        }
        let Some(hooks) = jvm_reverse_hooks_for(language_for_target(target)) else {
            return unavailable(CallRelationFailure::Unavailable, target);
        };
        let target_analyzer = hooks.target_analyzer(analyzer);
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        let Some(target_analyzer) = target_analyzer else {
            return unavailable(CallRelationFailure::Unavailable, target);
        };
        let selected =
            jvm_selected_inverse_detailed_for(analyzer, target_analyzer, target, &cancellation);
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        let selected = match selected {
            JvmSelectedReverseOutcome::Ready(answer) => answer,
            JvmSelectedReverseOutcome::Unavailable(_reason)
            | JvmSelectedReverseOutcome::TargetUncovered(_reason) => {
                return unavailable(CallRelationFailure::Unavailable, target);
            }
            JvmSelectedReverseOutcome::Stale(_reason) => {
                return unavailable(CallRelationFailure::Stale, target);
            }
            JvmSelectedReverseOutcome::Cancelled => {
                return CallRelationResult {
                    cancelled: true,
                    proof_authority: UsageProofAuthority::Native,
                    ..CallRelationResult::default()
                };
            }
            JvmSelectedReverseOutcome::StoreError(_reason) => {
                return unavailable(CallRelationFailure::StoreError, target);
            }
        };
        let result = project_incoming_calls(
            analyzer,
            target_analyzer,
            hooks,
            target,
            selected,
            limits,
            &cancellation,
        );
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        result
    }

    fn outgoing(
        &self,
        analyzer: &dyn IAnalyzer,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        let cancellation = cancellation.cloned().unwrap_or_default();
        // Cancellation first: a cancelled request must not resolve
        // analyzers, load source, or open a selected operation.
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        let result = super::native_outgoing::outgoing(analyzer, caller, limits, &cancellation);
        if cancellation.is_cancelled() {
            return cancelled_result();
        }
        result
    }
}

/// Test-support entry point for comparing native calls with the incumbent.
pub fn jvm_native_incoming_calls(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    limits: CallRelationLimits,
    cancellation: Option<&CancellationToken>,
) -> CallRelationResult {
    JvmNativeCallRelations.incoming(analyzer, target, limits, cancellation)
}

/// Pre-cutover name for [`jvm_native_incoming_calls`].
pub fn java_native_incoming_calls(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    limits: CallRelationLimits,
    cancellation: Option<&CancellationToken>,
) -> CallRelationResult {
    jvm_native_incoming_calls(analyzer, target, limits, cancellation)
}

/// Test-support entry point for native outgoing calls from one caller.
pub fn jvm_native_outgoing_calls(
    analyzer: &dyn IAnalyzer,
    caller: &CodeUnit,
    limits: CallRelationLimits,
    cancellation: Option<&CancellationToken>,
) -> CallRelationResult {
    JvmNativeCallRelations.outgoing(analyzer, caller, limits, cancellation)
}

/// Pre-cutover name for [`jvm_native_outgoing_calls`].
pub fn java_native_outgoing_calls(
    analyzer: &dyn IAnalyzer,
    caller: &CodeUnit,
    limits: CallRelationLimits,
    cancellation: Option<&CancellationToken>,
) -> CallRelationResult {
    jvm_native_outgoing_calls(analyzer, caller, limits, cancellation)
}

/// Whether `target` is a Scala source-backed primary constructor: a
/// synthetic callable whose signature metadata records the constructor
/// flag (auxiliary `def this` constructors are not synthetic and never
/// need this admission). Source-backed membership is metadata only —
/// the delegate's signature read, analyzed-file membership, and its
/// declaration list — never a source-text load: the shared preflight's
/// scan budget (including a zero `max_source_bytes`) must refuse before
/// any source is read, and the projection charges later source reads.
/// A synthetic constructor without indexed declarations (for example
/// from bytecode) stays rejected by the shared preflight.
pub(crate) fn admits_scala_primary_constructor(
    delegate: &dyn IAnalyzer,
    target: &CodeUnit,
) -> bool {
    if language_for_target(target) != Language::Scala
        || !target.is_synthetic()
        || !target.is_callable()
    {
        return false;
    }
    delegate
        .signature_metadata(target)
        .iter()
        .any(|metadata| metadata.callable_is_constructor())
        && delegate.is_analyzed(target.source())
        && delegate
            .declarations(target.source())
            .iter()
            .any(|unit| unit == target)
}

/// The cancelled result, mirroring the cancelled branch of the shared
/// `native_incoming_preflight` so the pre-admission check in `incoming`
/// returns exactly what the shared preflight would.
pub(super) fn cancelled_result() -> CallRelationResult {
    CallRelationResult {
        cancelled: true,
        caller_inventory: CallerInventoryCoverage::Incomplete,
        proof_authority: UsageProofAuthority::Native,
        ..CallRelationResult::default()
    }
}

fn project_incoming_calls(
    analyzer: &dyn IAnalyzer,
    target_analyzer: &dyn IAnalyzer,
    hooks: &'static dyn JvmReverseLanguageHooks,
    target: &CodeUnit,
    mut selected: JvmSelectedInverseResolution,
    limits: CallRelationLimits,
    cancellation: &CancellationToken,
) -> CallRelationResult {
    let mut result = CallRelationResult {
        proof_authority: UsageProofAuthority::Native,
        caller_inventory: if matches!(selected.edges.completeness, EdgeCompleteness::Complete) {
            CallerInventoryCoverage::Complete
        } else {
            CallerInventoryCoverage::Incomplete
        },
        diagnostics: incomplete_diagnostics(&selected.edges, target),
        ..CallRelationResult::default()
    };
    if result.caller_inventory == CallerInventoryCoverage::Complete
        && unenumerable_dispatch(target_analyzer, target)
    {
        result.diagnostics.push(diagnostic(
            CallRelationDiagnosticCode::AnalysisFailed,
            CallRelationDiagnosticPayload::JavaDispatchUnenumerable {
                target: target.fq_name().to_string(),
            },
            target.fq_name().to_string(),
            "native_call_dispatch_unenumerable",
        ));
    }
    let mut selected_edges = std::mem::take(&mut selected.edges.edges);
    selected_edges.sort_by(|left, right| {
        (
            left.site.file != *target.source(),
            &left.site.file,
            left.site.range.start_byte,
        )
            .cmp(&(
                right.site.file != *target.source(),
                &right.site.file,
                right.site.range.start_byte,
            ))
    });

    let mut rows = Vec::new();
    for edge in &selected_edges {
        if cancellation.is_cancelled() {
            result.cancelled = true;
            return result;
        }
        assert_eq!(
            &edge.target, target,
            "reverse batch preserves target identity"
        );
        let binding_target_count = selected.binding_target_count(&edge.site);
        if binding_target_count != Some(1) {
            let (code, reason) = if binding_target_count.is_some() {
                (
                    CallRelationDiagnosticCode::TargetsAmbiguous,
                    "native_call_target_ambiguous",
                )
            } else {
                (
                    CallRelationDiagnosticCode::AnalysisFailed,
                    "native_call_target_cardinality_unavailable",
                )
            };
            result.diagnostics.push(diagnostic(
                code,
                CallRelationDiagnosticPayload::JavaBindingCount {
                    count: binding_target_count,
                    enclosing: edge.site.enclosing.as_ref().map(Into::into),
                }
                .at(&edge.site.file, Some(edge.site.range)),
                "call_source".to_string(),
                reason,
            ));
        }
        rows.push((edge, ()));
    }
    let projected = project_selected_incoming(
        &mut JvmIncomingProjection {
            analyzer,
            target_analyzer,
            java: resolve_analyzer::<JavaAnalyzer>(analyzer),
            trees: HashMap::default(),
        },
        target,
        rows,
        limits,
        cancellation,
        &mut result,
    );
    if let Some(sites) = projected.unwrap_or_else(|never| match never {}) {
        finish_incoming_sites(sites, &mut result);
    }
    for site in &result.sites {
        let context = selected.execution_context(
            &site.file,
            site.callee_range.start_byte,
            site.callee_range.end_byte,
        );
        record_caller_context(
            &mut result.caller_inventory,
            &mut result.diagnostics,
            context,
            &site.file,
            &site.callee_range,
        );
    }
    if result.caller_inventory == CallerInventoryCoverage::Incomplete && result.sites.is_empty() {
        result.diagnostics.push(diagnostic(
            CallRelationDiagnosticCode::AnalysisFailed,
            CallRelationDiagnosticPayload::JavaWithoutInvocation {
                target: target.fq_name().to_string(),
            },
            target.fq_name().to_string(),
            "native_call_target_without_invocation_certificate",
        ));
    }
    // Constructor identity is a per-language hook rule; raw_call_site
    // preserves syntax kind.
    if target.is_class() || hooks.is_constructor_target(target_analyzer, target) {
        for site in &mut result.sites {
            site.kind = CallSyntaxKind::Constructor;
        }
    }
    result.with_diagnostic_limits(limits)
}

fn caller_context_reason(
    context: Option<ReverseReferenceExecutionContext>,
) -> Option<&'static str> {
    use brokk_bifrost_analysis::analyzer::read_ledger::reason;
    match context {
        // A present callable_site is the navigation owner: the store's
        // publication seal (validate_reference_execution_contexts) rejects any
        // method or constructor context whose callable_site is not the site's
        // owner, and selected reads serve only sealed fragments.
        Some(ReverseReferenceExecutionContext::Present {
            disposition: ResolutionReferenceExecutionDisposition::Callable,
            callable_site: Some(_),
            ..
        }) => None,
        Some(ReverseReferenceExecutionContext::Present {
            disposition: ResolutionReferenceExecutionDisposition::Callable,
            procedure_kind: Some(ProcedureKind::Lambda | ProcedureKind::Initializer),
            callable_site: None,
            ..
        }) => Some(reason::JAVA_CALLER_PUBLIC_IDENTITY_MISSING),
        Some(ReverseReferenceExecutionContext::Present {
            disposition: ResolutionReferenceExecutionDisposition::Unknown,
            ..
        }) => Some(reason::JAVA_REFERENCE_EXECUTION_CONTEXT_UNKNOWN),
        Some(ReverseReferenceExecutionContext::CapabilityAbsent) => {
            Some(reason::JAVA_REFERENCE_EXECUTION_CONTEXT_CAPABILITY_ABSENT)
        }
        Some(ReverseReferenceExecutionContext::RowAbsent) => {
            Some(reason::JAVA_REFERENCE_EXECUTION_CONTEXT_ROW_ABSENT)
        }
        Some(ReverseReferenceExecutionContext::Present { .. }) | None => {
            Some(reason::JAVA_REFERENCE_EXECUTION_CONTEXT_CORRUPT)
        }
    }
}

fn record_caller_context(
    coverage: &mut CallerInventoryCoverage,
    diagnostics: &mut Vec<CallRelationDiagnostic>,
    context: Option<ReverseReferenceExecutionContext>,
    file: &ProjectFile,
    range: &brokk_bifrost_core::analyzer::model::Range,
) {
    let Some(reason) = caller_context_reason(context) else {
        return;
    };
    *coverage = CallerInventoryCoverage::Incomplete;
    let message = CallRelationDiagnosticPayload::JavaCallerIncomplete {
        kind: reason.to_string(),
    }
    .at(file, Some(*range));
    if !diagnostics.iter().any(|item| {
        item.reason_kind.as_deref() == Some(reason)
            && item.context == "call_source"
            && item
                .location
                .iter()
                .any(|location| location.file == *file && location.range == Some(*range))
    }) {
        diagnostics.push(diagnostic(
            CallRelationDiagnosticCode::AnalysisFailed,
            message,
            "call_source".to_string(),
            reason,
        ));
    }
}

struct JvmIncomingProjection<'a> {
    analyzer: &'a dyn IAnalyzer,
    target_analyzer: &'a dyn IAnalyzer,
    java: Option<&'a JavaAnalyzer>,
    trees: HashMap<ProjectFile, CallerTree>,
}

impl IncomingCallProjection for JvmIncomingProjection<'_> {
    type Error = std::convert::Infallible;

    fn unenumerable_dispatch(&mut self, target: &CodeUnit) -> Result<bool, Self::Error> {
        Ok(unenumerable_dispatch(self.target_analyzer, target))
    }

    fn load_file(
        &mut self,
        file: &ProjectFile,
        budget: &mut IncomingFileBudget<'_>,
        diagnostics: &mut Vec<CallRelationDiagnostic>,
    ) -> Result<IncomingFile, Self::Error> {
        if budget.file_capacity_exhausted() {
            return Ok(IncomingFile::Rejected);
        }
        // Caller-file grammar dispatch: Java, Kotlin and Scala callers are
        // admitted through their own language's delegate (source, stale
        // check, facts) and grammar. A caller in a language without a hook
        // is rejected fail-closed here, never parsed under another grammar,
        // and the shared projection lowers the inventory to Incomplete.
        let language = language_for_file(file);
        if !caller_language_has_hook(language) {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaSourceUnavailable.at(file, None),
                "call_source".to_string(),
                "native_call_source_unavailable",
            ));
            return Ok(IncomingFile::Rejected);
        }
        let Some(caller_hooks) = jvm_reverse_hooks_for(language) else {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaSourceUnavailable.at(file, None),
                "call_source".to_string(),
                "native_call_source_unavailable",
            ));
            return Ok(IncomingFile::Rejected);
        };
        let Some(delegate) = caller_hooks.target_analyzer(self.analyzer) else {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaSourceUnavailable.at(file, None),
                "call_source".to_string(),
                "native_call_source_unavailable",
            ));
            return Ok(IncomingFile::Rejected);
        };
        let Some(inner) = caller_hooks.target_inner(delegate) else {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaSourceUnavailable.at(file, None),
                "call_source".to_string(),
                "native_call_source_unavailable",
            ));
            return Ok(IncomingFile::Rejected);
        };
        let Some(source) = delegate.indexed_source(file) else {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaSourceUnavailable.at(file, None),
                "call_source".to_string(),
                "native_call_source_unavailable",
            ));
            return Ok(IncomingFile::Rejected);
        };
        if !budget.source_fits(source.len()) {
            return Ok(IncomingFile::Rejected);
        }
        let Some(tree) = parse_caller_tree(file, language, &source) else {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::ParseFailed,
                CallRelationDiagnosticPayload::JavaParseFailed.at(file, None),
                "call_source".to_string(),
                "native_call_parse_failed",
            ));
            return Ok(IncomingFile::Rejected);
        };
        if !inner.source_matches_selected_native_content(file, &source) {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaSourceStale.at(file, None),
                "call_source".to_string(),
                "native_call_source_stale",
            ));
            return Ok(IncomingFile::Rejected);
        }
        let facts = delegate
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(file));
        if facts
            .as_ref()
            .is_some_and(|facts| facts.source() != source.as_str())
        {
            diagnostics.push(diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaStructuralSourceStale.at(file, None),
                "call_source".to_string(),
                "native_call_source_stale",
            ));
            return Ok(IncomingFile::Rejected);
        }
        assert!(
            budget.admit_source(source.len()),
            "prechecked source fits the unchanged budget"
        );
        self.trees.insert(file.clone(), tree);
        Ok(IncomingFile::Loaded(facts))
    }

    fn convention_syntax(&self, edge: &ReferenceEdgeRow) -> Option<CallSiteSyntax> {
        super::call_relation_hooks::convention_call_syntax(
            self.trees.get(&edge.site.file)?,
            edge.site.range,
            &edge.target,
        )
    }

    fn accept_reference(&self, edge: &ReferenceEdgeRow, _syntax: &CallSiteSyntax) -> bool {
        if edge.site.site_kind == Some(brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ConventionReference) {
            return self.convention_syntax(edge).is_some();
        }
        self.trees.get(&edge.site.file).is_some_and(|tree| {
            accepts_invocation(
                tree,
                edge.site.range.start_byte,
                edge.site.range.end_byte,
                Some(&edge.target),
            )
        })
    }

    fn caller(&self, edge: &ReferenceEdgeRow, syntax: &CallSiteSyntax) -> Option<CodeUnit> {
        // Resolve the enclosing caller through the caller file's own
        // language delegate; Java files resolve exactly as before.
        let delegate = jvm_reverse_hooks_for(language_for_file(&edge.site.file))
            .and_then(|caller_hooks| caller_hooks.target_analyzer(self.analyzer));
        match delegate {
            Some(delegate) => {
                structural_incoming_caller(delegate.structural_fact_providers(), edge, syntax)
            }
            None => edge.site.enclosing.clone(),
        }
    }

    fn join_reuse_verdict(
        &self,
        verdict: brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
    ) {
        // Java-caller budget refusals join the Java delegate exactly as the
        // pre-move provider did; without one, join the queried analyzer.
        match self.java {
            Some(java) => {
                brokk_bifrost_analysis::analyzer::IAnalyzer::join_reuse_verdict(java, verdict)
            }
            None => brokk_bifrost_analysis::analyzer::IAnalyzer::join_reuse_verdict(
                self.analyzer,
                verdict,
            ),
        }
    }

    fn report_issue(&self, issue: IncomingProjectionIssue<'_>) -> CallRelationDiagnostic {
        match issue {
            IncomingProjectionIssue::FactsUnavailable(file) => diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaFactsUnavailable.at(file, None),
                "call_source".to_string(),
                "native_call_facts_unavailable",
            ),
            IncomingProjectionIssue::OwnerUnavailable(edge) => diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaOwnerUnavailable {
                    enclosing: edge.site.enclosing.as_ref().map(Into::into),
                }
                .at(&edge.site.file, Some(edge.site.range)),
                "call_source".to_string(),
                "native_call_owner_unavailable",
            ),
        }
    }
}

fn incomplete_diagnostics(
    selected: &EdgeDerivationResult,
    target: &CodeUnit,
) -> Vec<CallRelationDiagnostic> {
    let EdgeCompleteness::Incomplete { reasons } = &selected.completeness else {
        return Vec::new();
    };
    reasons
        .iter()
        .map(|reason| {
            diagnostic(
                CallRelationDiagnosticCode::AnalysisFailed,
                CallRelationDiagnosticPayload::JavaInventoryIncomplete {
                    target: target.fq_name().to_string(),
                    reason: reason.into(),
                },
                target.fq_name().to_string(),
                "native_call_inventory_incomplete",
            )
        })
        .collect()
}

fn unavailable(reason: CallRelationFailure, target: &CodeUnit) -> CallRelationResult {
    CallRelationResult {
        proof_authority: UsageProofAuthority::Native,
        diagnostics: vec![diagnostic(
            CallRelationDiagnosticCode::AnalysisFailed,
            CallRelationDiagnosticPayload::Failure { reason },
            target.fq_name().to_string(),
            "native_call_unavailable",
        )],
        ..CallRelationResult::default()
    }
}

pub(super) fn diagnostic(
    code: CallRelationDiagnosticCode,
    message: impl Into<LocatedCallRelationDiagnostic>,
    context: impl Into<String>,
    reason_kind: &str,
) -> CallRelationDiagnostic {
    let mut diagnostic = CallRelationDiagnostic::new(code, message, context.into());
    diagnostic.reason_kind = Some(reason_kind.to_owned());
    diagnostic
}

#[cfg(test)]
mod caller_context_tests {
    use super::*;

    #[test]
    fn selected_execution_context_controls_caller_identity() {
        let state = |disposition, procedure_kind, callable_site| {
            Some(ReverseReferenceExecutionContext::Present {
                disposition,
                procedure_kind,
                initializer_is_static: None,
                callable_site,
            })
        };
        let file = ProjectFile::new(std::env::temp_dir(), "Caller.java");
        let range = brokk_bifrost_core::analyzer::model::Range {
            start_byte: 1,
            end_byte: 2,
            start_line: 0,
            end_line: 0,
        };
        for (context, expected) in [
            (state(ResolutionReferenceExecutionDisposition::Callable, Some(ProcedureKind::Lambda), None), Some(brokk_bifrost_analysis::analyzer::read_ledger::reason::JAVA_CALLER_PUBLIC_IDENTITY_MISSING)),
            (state(ResolutionReferenceExecutionDisposition::Unknown, None, None), Some(brokk_bifrost_analysis::analyzer::read_ledger::reason::JAVA_REFERENCE_EXECUTION_CONTEXT_UNKNOWN)),
            (Some(ReverseReferenceExecutionContext::RowAbsent), Some(brokk_bifrost_analysis::analyzer::read_ledger::reason::JAVA_REFERENCE_EXECUTION_CONTEXT_ROW_ABSENT)),
            (Some(ReverseReferenceExecutionContext::CapabilityAbsent), Some(brokk_bifrost_analysis::analyzer::read_ledger::reason::JAVA_REFERENCE_EXECUTION_CONTEXT_CAPABILITY_ABSENT)),
            (state(ResolutionReferenceExecutionDisposition::NonExecutable, None, None), Some(brokk_bifrost_analysis::analyzer::read_ledger::reason::JAVA_REFERENCE_EXECUTION_CONTEXT_CORRUPT)),
        ] {
            let mut coverage = CallerInventoryCoverage::Complete;
            let mut diagnostics = Vec::new();
            record_caller_context(&mut coverage, &mut diagnostics, context, &file, &range);
            assert_eq!(coverage, if expected.is_some() { CallerInventoryCoverage::Incomplete } else { CallerInventoryCoverage::Complete });
            assert_eq!(diagnostics.first().and_then(|entry| entry.reason_kind.as_deref()), expected);
        }
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::{DeclarationInfo, SignatureMetadata};
    use std::collections::BTreeSet;

    /// An analyzer that must never be queried: an already-cancelled
    /// request short-circuits before resolution, admission probing, or
    /// any source load, so every load-shaped method panics.
    struct PanicOnQueryAnalyzer;

    impl CodeUnitIndex for PanicOnQueryAnalyzer {
        fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
            panic!("cancelled request must not touch the analyzer")
        }

        fn languages(&self) -> BTreeSet<Language> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn declarations(&self, _file: &ProjectFile) -> BTreeSet<CodeUnit> {
            panic!("cancelled request must not load declarations")
        }

        fn signature_metadata(&self, _code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
            panic!("cancelled request must not read signature metadata")
        }

        fn is_analyzed(&self, _file: &ProjectFile) -> bool {
            panic!("refused scan grant must not touch the analyzer")
        }

        fn indexed_source(&self, _file: &ProjectFile) -> Option<String> {
            panic!("cancelled request must not load source")
        }

        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit>> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn search_definitions(&self, _query: &str, _exact: bool) -> BTreeSet<CodeUnit> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn enclosing_code_unit(
            &self,
            _file: &ProjectFile,
            _range: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<CodeUnit> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn enclosing_code_unit_for_lines(
            &self,
            _file: &ProjectFile,
            _start_line: usize,
            _end_line: usize,
        ) -> Option<CodeUnit> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn get_skeleton(&self, _unit: &CodeUnit) -> Option<String> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn get_skeleton_header(&self, _unit: &CodeUnit) -> Option<String> {
            panic!("cancelled request must not touch the analyzer")
        }

        fn get_sources(&self, _unit: &CodeUnit, _include_dependents: bool) -> BTreeSet<String> {
            panic!("cancelled request must not touch the analyzer")
        }
    }

    impl IAnalyzer for PanicOnQueryAnalyzer {
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }

        fn update_all(&self) -> Self {
            unimplemented!()
        }

        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<DeclarationInfo> {
            unimplemented!()
        }

        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
    }

    fn scala_synthetic_primary_constructor() -> CodeUnit {
        use brokk_bifrost_core::analyzer::fq_name::{FqName, SegmentKind, segment_interner};
        use brokk_bifrost_core::analyzer::model::CodeUnitType;
        let fq = FqName::new()
            .with_pushed(segment_interner().intern("sample", SegmentKind::Package))
            .with_pushed(segment_interner().intern("Gadget", SegmentKind::Type))
            .with_pushed(segment_interner().intern("Gadget", SegmentKind::Member));
        CodeUnit::with_signature_and_fq(
            ProjectFile::new(std::env::temp_dir(), "ScalaTargets.scala"),
            CodeUnitType::Function,
            "sample",
            "Gadget.Gadget",
            Some("(Int)".to_string()),
            true,
            fq,
        )
    }

    /// A delegate that serves metadata reads but panics on any source
    /// load: primary-constructor admission must never read source text,
    /// so a zero scan budget can refuse before source is touched.
    struct MetadataOnlyAnalyzer {
        target: CodeUnit,
    }

    impl CodeUnitIndex for MetadataOnlyAnalyzer {
        fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project {
            panic!("admission must not touch the project")
        }

        fn languages(&self) -> BTreeSet<Language> {
            panic!("admission must not touch languages")
        }

        fn declarations(&self, _file: &ProjectFile) -> BTreeSet<CodeUnit> {
            BTreeSet::from([self.target.clone()])
        }

        fn signature_metadata(&self, _code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
            vec![SignatureMetadata::new("Gadget", Vec::new()).with_callable_constructor()]
        }

        fn is_analyzed(&self, _file: &ProjectFile) -> bool {
            true
        }

        fn indexed_source(&self, _file: &ProjectFile) -> Option<String> {
            panic!("admission must not load source")
        }

        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit>> {
            panic!("admission must not touch all declarations")
        }

        fn search_definitions(&self, _query: &str, _exact: bool) -> BTreeSet<CodeUnit> {
            panic!("admission must not search definitions")
        }

        fn enclosing_code_unit(
            &self,
            _file: &ProjectFile,
            _range: &brokk_bifrost_core::analyzer::model::Range,
        ) -> Option<CodeUnit> {
            panic!("admission must not resolve enclosing units")
        }

        fn enclosing_code_unit_for_lines(
            &self,
            _file: &ProjectFile,
            _start_line: usize,
            _end_line: usize,
        ) -> Option<CodeUnit> {
            panic!("admission must not resolve enclosing units")
        }

        fn get_skeleton(&self, _unit: &CodeUnit) -> Option<String> {
            panic!("admission must not read skeletons")
        }

        fn get_skeleton_header(&self, _unit: &CodeUnit) -> Option<String> {
            panic!("admission must not read skeletons")
        }

        fn get_sources(&self, _unit: &CodeUnit, _include_dependents: bool) -> BTreeSet<String> {
            panic!("admission must not read sources")
        }
    }

    impl IAnalyzer for MetadataOnlyAnalyzer {
        fn update_with_listing(
            &self,
            _: &BTreeSet<ProjectFile>,
            _: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            unimplemented!()
        }

        fn update_all(&self) -> Self {
            unimplemented!()
        }

        fn find_nearest_declaration(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
            _: &str,
        ) -> Option<DeclarationInfo> {
            unimplemented!()
        }

        fn is_access_expression(&self, _: &ProjectFile, _: usize, _: usize) -> bool {
            false
        }
    }

    #[test]
    fn scala_primary_constructor_admission_is_metadata_only() {
        // Admission reads signature metadata, analyzed membership, and
        // declarations only. The fake panics on indexed_source, so any
        // source load before the shared preflight's budget refusal
        // fails this test instead of silently bypassing the scan grant.
        let target = scala_synthetic_primary_constructor();
        let delegate = MetadataOnlyAnalyzer {
            target: target.clone(),
        };
        assert!(admits_scala_primary_constructor(&delegate, &target));
    }

    #[test]
    fn cancelled_scala_primary_constructor_request_short_circuits() {
        // The admission probe for a Scala synthetic primary constructor
        // resolves the delegate and reads metadata; cancellation must be
        // checked before it, exactly like the shared preflight.
        let analyzer = PanicOnQueryAnalyzer;
        let target = scala_synthetic_primary_constructor();
        assert!(target.is_synthetic() && target.is_callable());
        let token = CancellationToken::new();
        token.cancel();
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 100,
            max_source_bytes: usize::MAX,
            max_candidates: 100,
        };
        let result = JvmNativeCallRelations.incoming(&analyzer, &target, limits, Some(&token));
        assert!(result.cancelled);
        assert_eq!(result.caller_inventory, CallerInventoryCoverage::Incomplete);
        assert!(result.sites.is_empty());
        assert!(result.diagnostics.is_empty());
    }

    #[test]
    fn scala_primary_constructor_zero_source_budget_refused_before_admission() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationScanLimit;
        // The scan-grant refusal runs before any analyzer lookup: the
        // fake panics on is_analyzed/declarations/indexed_source, so
        // reaching admission under a zero source budget fails here
        // instead of reparsing dirty source.
        let analyzer = PanicOnQueryAnalyzer;
        let target = scala_synthetic_primary_constructor();
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 100,
            max_source_bytes: 0,
            max_candidates: 100,
        };
        let result = JvmNativeCallRelations.incoming(&analyzer, &target, limits, None);
        assert!(result.truncated);
        assert_eq!(result.caller_inventory, CallerInventoryCoverage::Incomplete);
        assert!(result.sites.is_empty());
        assert_eq!(result.diagnostics.len(), 1, "{:?}", result.diagnostics);
        assert_eq!(
            result.diagnostics[0].code,
            CallRelationDiagnosticCode::ScanGrantRefused(CallRelationScanLimit::SourceBytes)
        );
    }
}
