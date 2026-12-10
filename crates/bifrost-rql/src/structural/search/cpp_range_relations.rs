//! Query-local C/C++ range relations for the direct CodeQL parity slice.
//!
//! The call relations deliberately operate on an existing call-binding row.
//! Policies must establish the exact declared library identity with
//! `resolved-call` before selecting one of these relations; this module only
//! asks the bounded C++ producer about the already-selected call range.

use super::call_binding::CallBindingValue;
use super::*;
use brokk_bifrost_core::analyzer::cpp_facts::{CppRangeFactOutcome, CppRangeRule};

/// Ask the mounted C/C++ analyzer to qualify one exact range. Without one the
/// provider is unavailable, which is reported as incomplete.
fn range_fact(
    analyzer: &dyn IAnalyzer,
    rule: CppRangeRule,
    file: &ProjectFile,
    range: Range,
    cancellation: Option<&CancellationToken>,
) -> Result<CppRangeFactOutcome, DerivationExecutionCause> {
    analyzer
        .cpp_range_fact(analyzer, rule, file, range, cancellation)
        .unwrap_or(Err(DerivationExecutionCause::Provider))
}

fn report_incomplete(
    file: &ProjectFile,
    rule: &'static str,
    reason: &'static str,
    incompleteness: Incompleteness,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) {
    let language = crate::analyzer::common::language_for_file(file).config_label();
    let message = brokk_bifrost_core::bounded_prose!(
        "{rule}: C/C++ range evidence is incomplete ({reason}) for {}",
        rel_path_string(file)
    );
    if diagnostics.iter().any(|diagnostic| {
        diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && diagnostic.language == language
            && diagnostic.message == message
    }) {
        return;
    }
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
        origin_paths: DiagnosticOriginPaths::Global,
        ambiguity_sites: Vec::new(),
        has_non_utf8_refusal: false,
        refusal_sites: Default::default(),
        undecided_call_sites: Default::default(),
        call_relation_facts: None,
        uses_omissions: Vec::new(),
        incompleteness,
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        impact: CodeQueryDiagnosticImpact::Incomplete,
        branch: Vec::new(),
        language,
        message,
        exhausted_roots: Vec::new(),
        withheld_rows_path: None,
        step_index: None,
        step_op: None,
        no_rows_reason: None,
        cause_codes: Vec::new(),
    }));
}

fn retain_structural_match_for_binding(
    outcome: Result<CppRangeFactOutcome, DerivationExecutionCause>,
    value: &CallBindingValue,
    rule: &'static str,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    match outcome {
        Ok(CppRangeFactOutcome::Proven(_)) => {
            vec![pipeline_expansion(PipelineValue::StructuralMatch(
                value
                    .site
                    .shape
                    .seed
                    .as_ref()
                    .expect("source call bindings retain their structural seed")
                    .clone(),
            ))]
        }
        Ok(CppRangeFactOutcome::NotApplicable) => Vec::new(),
        Ok(CppRangeFactOutcome::Incomplete(reason)) => {
            report_incomplete(
                value.file(),
                rule,
                reason,
                Incompleteness::Content,
                diagnostics,
            );
            Vec::new()
        }
        Err(cause) => {
            report_incomplete(
                value.file(),
                rule,
                "cpp_syntax_unavailable",
                Incompleteness::Operational(cause),
                diagnostics,
            );
            Vec::new()
        }
    }
}

pub(super) fn bad_strncpy_size_expansions(
    analyzer: &dyn IAnalyzer,
    value: &CallBindingValue,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    if value.row().formal_index != Some(2) {
        return Vec::new();
    }
    retain_structural_match_for_binding(
        range_fact(
            analyzer,
            CppRangeRule::BadStrncpySize,
            value.file(),
            value.site.report.range,
            cancellation,
        ),
        value,
        "cpp-bad-strncpy-size",
        diagnostics,
    )
}

pub(super) fn network_to_host_function_as_array_bound_expansions(
    analyzer: &dyn IAnalyzer,
    value: &CallBindingValue,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    if value.row().formal_index != Some(0) {
        return Vec::new();
    }
    retain_structural_match_for_binding(
        range_fact(
            analyzer,
            CppRangeRule::NetworkToHostFunctionAsArrayBound,
            value.file(),
            value.site.report.range,
            cancellation,
        ),
        value,
        "cpp-network-to-host-function-as-array-bound",
        diagnostics,
    )
}

fn retain_structural_match(
    outcome: Result<CppRangeFactOutcome, DerivationExecutionCause>,
    seed: &Arc<SeedMatch>,
    rule: &'static str,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    match outcome {
        Ok(CppRangeFactOutcome::Proven(_)) => {
            vec![pipeline_expansion(PipelineValue::StructuralMatch(
                seed.clone(),
            ))]
        }
        Ok(CppRangeFactOutcome::NotApplicable) => Vec::new(),
        Ok(CppRangeFactOutcome::Incomplete(reason)) => {
            report_incomplete(
                &seed.file,
                rule,
                reason,
                Incompleteness::Content,
                diagnostics,
            );
            Vec::new()
        }
        Err(cause) => {
            report_incomplete(
                &seed.file,
                rule,
                "cpp_syntax_unavailable",
                Incompleteness::Operational(cause),
                diagnostics,
            );
            Vec::new()
        }
    }
}

pub(super) fn inconsistent_loop_direction_expansions(
    analyzer: &dyn IAnalyzer,
    seed: &Arc<SeedMatch>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    if seed.language != Language::Cpp {
        return Vec::new();
    }
    let range = seed.facts.node(seed.fact_match.node).range;
    retain_structural_match(
        range_fact(
            analyzer,
            CppRangeRule::InconsistentLoopDirection,
            &seed.file,
            range,
            cancellation,
        ),
        seed,
        "cpp-inconsistent-loop-direction",
        diagnostics,
    )
}

pub(super) fn unsafe_array_for_days_of_the_year_expansions(
    analyzer: &dyn IAnalyzer,
    seed: &Arc<SeedMatch>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> Vec<PipelineExpansion> {
    if seed.language != Language::Cpp {
        return Vec::new();
    }
    let range = seed.facts.node(seed.fact_match.node).range;
    retain_structural_match(
        range_fact(
            analyzer,
            CppRangeRule::UnsafeArrayForDaysOfTheYear,
            &seed.file,
            range,
            cancellation,
        ),
        seed,
        "cpp-leap-year-unsafe-array-for-days-of-the-year",
        diagnostics,
    )
}
