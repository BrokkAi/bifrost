//! Query projection for direct procedure-local C/C++ provenance rules.

use super::call_binding::CallBindingValue;
use super::results::{CodeQueryDiagnostic, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact};
use super::*;
use brokk_bifrost_analysis::analyzer::read_ledger::reason as derivation_reason;

use brokk_bifrost_core::analyzer::cpp_facts::{
    CppProvenanceFact, CppProvenanceOutcome, CppProvenanceRule,
};
use brokk_bifrost_rql::CppProvenanceFilter;

pub(super) fn provenance_expansions_for_call_binding(
    workspace: Option<&WorkspaceAnalyzer>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    value: &CallBindingValue,
    filter: &CppProvenanceFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    let seed = value
        .site
        .shape
        .seed
        .as_ref()
        .expect("source call bindings retain their structural seed");
    provenance_expansions_with_model_key(
        workspace,
        semantic,
        seed,
        filter,
        value
            .site
            .selector
            .exact
            .then_some(value.site.modeled_key.as_ref())
            .flatten(),
        cancellation,
        diagnostics,
    )
}

pub(super) fn provenance_expansions(
    workspace: Option<&WorkspaceAnalyzer>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    seed: &Arc<SeedMatch>,
    filter: &CppProvenanceFilter,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    provenance_expansions_with_model_key(
        workspace,
        semantic,
        seed,
        filter,
        None,
        cancellation,
        diagnostics,
    )
}

fn provenance_expansions_with_model_key(
    workspace: Option<&WorkspaceAnalyzer>,
    semantic: &mut Option<SemanticQueryContext<'_>>,
    seed: &Arc<SeedMatch>,
    filter: &CppProvenanceFilter,
    modeled_key: Option<&brokk_bifrost_analysis::analyzer::usages::effects::ModeledProcedureKey>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    if seed.language != Language::Cpp {
        return Vec::new();
    }
    let Some(workspace) = workspace else {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: seed.language.config_label(),
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "C/C++ provenance requires a semantic workspace",
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
        return Vec::new();
    };
    let Some(semantic) = semantic.as_mut() else {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: seed.language.config_label(),
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "C/C++ provenance requires procedure semantics",
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
        return Vec::new();
    };
    let rules = if filter.rules.is_empty() {
        CppProvenanceRule::ALL.to_vec()
    } else {
        filter.rules.clone()
    };
    let anchor = seed.facts.node(seed.fact_match.node).range;
    let procedures = semantic.procedure_of_match(seed);
    let mut matched = false;
    for procedure in procedures {
        for rule in rules.iter().copied() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                diagnostics.push(super::QueryExecutionState::diagnostic(
                    workspace.analyzer(),
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        origin_paths: DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        undecided_call_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: seed.language.config_label(),
                        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "C/C++ provenance selection was cancelled",
                        ),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    }),
                    Some(DerivationExecutionCause::Cancelled),
                ));
                return Vec::new();
            }
            let outcome = workspace
                .analyzer()
                .cpp_provenance_for_anchor(
                    workspace,
                    &procedure.handle,
                    anchor,
                    rule,
                    modeled_key,
                    cancellation,
                )
                .unwrap_or(CppProvenanceOutcome {
                    fact: None,
                    complete: false,
                    reason: Some(derivation_reason::CPP_ANALYZER_UNAVAILABLE),
                });
            if !outcome.complete {
                report_incomplete(
                    workspace.analyzer(),
                    diagnostics,
                    seed,
                    rule,
                    outcome.reason,
                );
            }
            if outcome
                .fact
                .is_some_and(|fact| fact_matches_rule(&fact, rule))
            {
                matched = true;
            }
        }
    }
    matched
        .then(|| pipeline_expansion(PipelineValue::StructuralMatch(seed.clone())))
        .into_iter()
        .collect()
}

fn fact_matches_rule(fact: &CppProvenanceFact, rule: CppProvenanceRule) -> bool {
    fact.rule == rule
}

fn report_incomplete(
    analyzer: &dyn IAnalyzer,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    seed: &SeedMatch,
    rule: CppProvenanceRule,
    reason: Option<&'static str>,
) {
    diagnostics.push(super::QueryExecutionState::diagnostic(
        analyzer,
        CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: seed.language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "C/C++ provenance rule {} is incomplete for {}: {}",
                rule.label(),
                rel_path_string(&seed.file),
                reason.unwrap_or(derivation_reason::UNKNOWN)
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }),
        CodeQueryDiagnosticCode::from_execution_reason(
            CodeQueryDiagnosticCode::EffectDerivationIncomplete,
            reason.unwrap_or(derivation_reason::UNKNOWN),
        )
        .1,
    ));
}
