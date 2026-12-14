//! The seed checks and the depth-zero exit summary shared by the operators
//! that project the exit payloads of one Rust procedure: contract cases and
//! value transfers.

use super::interproc::Report;
use super::summary::ProcedureSummary;
use super::*;

/// The procedure of a seed an exit-payload operator accepts, with its
/// language. Anything but a Rust procedure is reported and refused.
pub(super) fn exit_seed<'s>(
    seed: &'s PipelineValue,
    operator: &str,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
) -> Option<(&'static str, &'s SemanticProcedureValue)> {
    let language = crate::analyzer::common::language_for_file(code_row_file(seed)).config_label();
    let PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)) = seed else {
        let mut diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::InvalidPlan,
            Incompleteness::Content,
            language,
            brokk_bifrost_core::bounded_prose!("{operator} requires a procedure seed"),
            Vec::new(),
        );
        diagnostic.impact = CodeQueryDiagnosticImpact::Invalid;
        diagnostics.push(diagnostic);
        return None;
    };
    if language != "rust" {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_prose!(
                    "{operator}: UnsupportedLanguage: {language} seeds are not analyzed"
                ),
            ),
        );
        return None;
    }
    Some((language, &**procedure))
}

#[cfg(test)]
thread_local! {
    /// Test hook: the name of the one procedure whose summary fails, and the
    /// cause it fails for.
    pub(super) static FAIL_SUMMARY_OF: std::cell::RefCell<Option<(String, Incompleteness)>> =
        const { std::cell::RefCell::new(None) };
    /// Test hook: the failure above happens once, and the next summary of the
    /// same procedure is made.
    pub(super) static FAIL_SUMMARY_ONCE: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// What an exit-payload operator reads from the summary of its seed.
pub(super) struct ExitRun<'x, 'd, 'a, 's, 'q> {
    pub(super) report: &'x mut Report<'d>,
    pub(super) engine: &'x Engine<'a, 's, 'q>,
    pub(super) summary: &'x ProcedureSummary,
    /// The seed's workspace-relative path.
    pub(super) path: String,
    /// The classification gaps of the summary, by kind.
    pub(super) classification: BTreeMap<String, BTreeSet<String>>,
}

/// Summarize the return and raise exits of `procedure` at depth zero with their
/// payloads, then hand the summary to `project`. A cancelled query or a missing
/// semantic workspace is reported and projects nothing: `failed` makes the
/// result that stands for the summary the run could not produce.
#[allow(clippy::too_many_arguments)]
pub(super) fn with_exit_summary<R>(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    language: &'static str,
    operator: &str,
    procedure: &SemanticProcedureValue,
    wanted: &dyn Fn(GuardedPathEventKind) -> bool,
    callee_substitution: bool,
    port: Option<ValueTransferPort>,
    pinned: Option<&[crate::analyzer::semantic::CallSiteId]>,
    failed: impl FnOnce(Incompleteness) -> R,
    project: impl FnOnce(ExitRun<'_, '_, '_, '_, '_>) -> R,
) -> R {
    let uncancelled = CancellationToken::new();
    let cancel = cancellation.unwrap_or(&uncancelled);
    if cancel.is_cancelled() {
        super::super::pipeline::push_cancelled_diagnostic(diagnostics);
        return failed(Incompleteness::Operational(
            DiagnosticExecutionCause::Cancelled,
        ));
    }
    let Some(semantic) = semantic else {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_prose!(
                    "{operator} requires a semantic workspace and none is available"
                ),
            ),
        );
        return failed(Incompleteness::Content);
    };
    #[cfg(test)]
    let forced = FAIL_SUMMARY_OF.with(|forced| {
        let hit = forced
            .borrow()
            .as_ref()
            .filter(|(name, _)| name == super::interproc::procedure_name(&procedure.handle))
            .map(|(_, cause)| *cause);
        if hit.is_some() && FAIL_SUMMARY_ONCE.with(std::cell::Cell::get) {
            *forced.borrow_mut() = None;
        }
        hit
    });
    #[cfg(test)]
    if let Some(cause) = forced {
        // What a summary that failed for this cause would have reported.
        let mut report = Report::new(language, diagnostics, sink);
        match cause {
            Incompleteness::Content => report.partial(brokk_bifrost_core::bounded_prose!(
                "a forced summary failure"
            )),
            Incompleteness::Operational(DiagnosticExecutionCause::Cancelled) => report.cancel(),
            Incompleteness::ConfiguredCap | Incompleteness::Operational(_) => report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!("a forced summary refusal"),
                exhausted_root(
                    rel_path_string(procedure.file()),
                    procedure.wire_id(),
                    "guarded_paths/retained_bytes",
                    0,
                    0,
                ),
            ),
        }
        return failed(cause);
    }
    let path = rel_path_string(procedure.file());
    let mut report = Report::new(language, diagnostics, sink);
    let provider = semantic.icfg_provider();
    let plan = interproc::plan_outgoing(
        semantic,
        &provider,
        &mut report,
        cancel,
        procedure,
        None,
        0,
        &path,
    );
    let caller_sites = HashMap::default();
    let needs = summary::Needs {
        wanted,
        direction: GuardedPathDirection::Outgoing,
        depth: 0,
        pinned,
        caller_sites: &caller_sites,
        exit_payloads: true,
        callee_substitution,
        port,
    };
    let account = super::super::semantic::GuardedPathsResidentAccount::new(semantic);
    report.stop = None;
    let Some(summarized) = summary::summarize(
        analyzer,
        token,
        &account,
        &provider,
        cancel,
        &mut report,
        &plan.arena,
        procedure,
        &needs,
    ) else {
        // What summarize reported is why it stopped; a stop it did not report is
        // reported here, as the content failure it is.
        let cause = report.stop.unwrap_or_else(|| {
            report.partial(brokk_bifrost_core::bounded_prose!(
                "{operator} could not summarize {}",
                path
            ));
            Incompleteness::Content
        });
        return failed(cause);
    };
    let engine = Engine::new(
        &account,
        summarized.summaries,
        summarized.states,
        summarized.truncation,
    );
    let Some(summary) = engine.try_summary(0) else {
        // Absent because a budget or a cancellation ended summarization.
        return failed(Incompleteness::Operational(match engine.truncation {
            Truncation::Cancelled => DiagnosticExecutionCause::Cancelled,
            Truncation::BudgetRefused | Truncation::None => DiagnosticExecutionCause::Budget,
        }));
    };
    let mut classification: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (kind, detail) in &summary.classification {
        classification
            .entry(format!("{kind:?}"))
            .or_default()
            .insert(detail.clone());
    }
    project(ExitRun {
        report: &mut report,
        engine: &engine,
        summary,
        path,
        classification,
    })
}
