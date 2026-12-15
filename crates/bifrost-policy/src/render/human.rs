//! Deterministic, terminal-safe human policy-report rendering.

use std::io::{self, Write};

use brokk_bifrost_policy_api::escape_terminal_text;

use crate::display_path::TaintDisplayPath;
use crate::{PolicyDiffReview, PolicyIncrementalReview, PolicyRunScope, PolicyRunScopeKind};

use super::super::{
    BoundedWitness, CategoryPredicate, CertaintyReason, ClassificationProvenance, CvssAssessment,
    CvssAssessmentProvenance, CvssAssessmentVariant, CvssComponentResult, CvssMetricEvidence,
    CvssNomenclature, CvssSeverity, CvssUnscoredReason, CvssVersion,
    EndpointDefinitionSchemaResolution, EndpointObservationPhase, EndpointOrigin, EndpointRole,
    EndpointTaintSemantics, EvidenceRef, FindingCertainty, FindingClassification,
    FindingCompleteness, FindingDiffDisposition, FindingIdentityStability, FindingSeverity,
    FurtherFindingsAbsent, MatchFindingAnchor, MatchResultDomain, OrganizationalRiskAssessment,
    PolicyAnalysisType, PolicyCapability, PolicyDependencyPackActivationMode,
    PolicyDiagnosticImpact, PolicyDiagnosticSeverity, PolicyEndpointBinding, PolicyFailureReason,
    PolicyFinding, PolicyFindingEvidence, PolicyIncompleteReason, PolicyLocationRelationship,
    PolicyMessageSpec, PolicyObligation, PolicyOverlayScope, PolicyPackActivationReview,
    PolicyPackDecisionStatus, PolicyQueryProof, PolicyQueryProvenance, PolicyQueryResultRef,
    PolicyReportDocument, PolicyRuleDescriptor, PolicyRun, PolicyRunCompletion,
    PolicySelectionProvenance, PolicySeveritySpec, PolicySourceLocation, PolicySuppressionDecision,
    PolicySuppressionMatchState, PolicySuppressionOrphanState, PolicySuppressionPolicyHashState,
    PolicySuppressionReview, PolicySuppressionTemporalState, ProofMetadata, ProofReason,
    RelatedLocationOmissions, ResolvedEndpointDependency, ResolvedEndpointIdentity,
    ResolvedEndpointManifestEntry, ResolvedEndpointSelectorSchemas, ResolvedEndpointSetDependency,
    ResolvedMatchDirectoryManifest, ResolvedPrecedenceEdge, ResolvedTypestateTerminal,
    SchemaVersionOrigin, SchemaVersionResolution, StableSemanticIdentity, SubjectVerdict,
    TaintSourceEvidence, TypestateViolationEvidence,
};

use super::{BoundedWriter, PolicyRenderError, ensure_supported_schema, map_io_error};

#[cfg(test)]
mod human_run_summary_tests;

const MAX_CONCISE_WITNESS_STEPS: usize = 12;

/// Amount of policy audit detail included in human output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum HumanRenderDetail {
    /// A compact, scan-oriented finding list.
    #[default]
    Concise,
    /// The complete finding evidence, provenance, and rule manifest.
    Verbose,
}

/// Resolved presentation style for human output.
///
/// The renderer never detects terminals or reads environment variables. CLI
/// callers resolve those concerns before selecting a style.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum HumanRenderColor {
    /// Stable ASCII text without terminal control sequences.
    #[default]
    Plain,
    /// ANSI severity colors and Unicode status symbols.
    Ansi,
}

/// Deterministic human output options for schema version 2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HumanRenderOptions {
    detail: HumanRenderDetail,
    color: HumanRenderColor,
}

impl HumanRenderOptions {
    pub const fn new(detail: HumanRenderDetail, color: HumanRenderColor) -> Self {
        Self { detail, color }
    }

    pub const fn detail(self) -> HumanRenderDetail {
        self.detail
    }

    pub const fn color(self) -> HumanRenderColor {
        self.color
    }
}

/// Write a deterministic, terminal-safe summary of a canonical report.
pub fn write_policy_human<W: Write>(
    report: &PolicyReportDocument,
    options: &HumanRenderOptions,
    output: W,
    max_serialized_bytes: usize,
) -> Result<u64, PolicyRenderError> {
    ensure_supported_schema(report)?;
    let mut output = BoundedWriter::new(output, max_serialized_bytes);

    if options.detail() == HumanRenderDetail::Concise {
        write_concise_report(&mut output, report, options.color())?;
        output.flush().map_err(map_io_error)?;
        return Ok(output.bytes_written());
    }

    write_report_header(&mut output, report)?;
    writeln!(output, "\nFindings").map_err(map_io_error)?;
    let retained_findings = report.runs().iter().flat_map(PolicyRun::findings).count();
    if retained_findings == 0 {
        writeln!(output, "  No retained findings.").map_err(map_io_error)?;
    } else {
        for run in report.runs() {
            for finding in run.findings() {
                write_finding(&mut output, finding, options.color())?;
            }
        }
    }

    write_not_run_policies(&mut output, report)?;
    writeln!(output, "\nAnalysis warnings").map_err(map_io_error)?;
    write_schema_inference_notes(&mut output, report)?;
    for diagnostic in report.diagnostics() {
        write!(
            output,
            "report diagnostic: [{}] {}: {}",
            diagnostic_severity(diagnostic.severity()),
            report_diagnostic_code(diagnostic.code()),
            escape_terminal_text(diagnostic.message()),
        )
        .map_err(map_io_error)?;
        write_related_location_omissions(
            &mut output,
            "  ",
            diagnostic.omitted_related_locations_lower_bound(),
        )?;
        if let Some(source) = diagnostic.source() {
            write!(output, " ({})", escape_terminal_text(source.as_str())).map_err(map_io_error)?;
            if let Some(range) = diagnostic.byte_range() {
                write!(output, ":{}-{}", range.start(), range.end()).map_err(map_io_error)?;
            }
        }
        writeln!(output).map_err(map_io_error)?;
        for related in diagnostic.related() {
            writeln!(
                output,
                "  related: {}:{}-{}: {}",
                escape_terminal_text(related.source.as_str()),
                related.range.start,
                related.range.end,
                escape_terminal_text(&related.message),
            )
            .map_err(map_io_error)?;
        }
    }
    if report.diagnostics_truncated() {
        writeln!(
            output,
            "report diagnostics truncated: at least {} omitted; worst severity {}",
            report.omitted_diagnostics_lower_bound(),
            report
                .worst_omitted_diagnostic_severity()
                .map_or("unknown", diagnostic_severity),
        )
        .map_err(map_io_error)?;
    }

    for run in report.runs() {
        if matches!(run.completion(), PolicyRunCompletion::NotRun { .. }) {
            continue;
        }
        write_run_diagnostics(&mut output, run)?;
        write_run_obligations(&mut output, run, options.detail())?;
        write_subject_verdicts(&mut output, run)?;
        if !run.completion().is_exhaustive()
            || run.diagnostics_truncated()
            || scope_requires_complete_notice(run.scope())
        {
            let rule = report
                .rules()
                .iter()
                .find(|rule| {
                    rule.policy_id() == run.policy_id()
                        && rule.policy_hash() == run.policy_hash()
                        && rule.analysis_type() == run.analysis_type()
                })
                .ok_or(PolicyRenderError::InvalidCanonicalReport {
                    detail: "policy run has no matching rule descriptor",
                })?;
            if !run.completion().is_exhaustive() || run.diagnostics_truncated() {
                write_run_completion(&mut output, run, rule.name())?;
            } else {
                write_complete_run_scope(&mut output, run, rule.name())?;
            }
        }
    }
    if !report_has_analysis_warnings(report) {
        writeln!(output, "  None.").map_err(map_io_error)?;
    }

    write_verbose_dependency_models(&mut output, report)?;

    // Keep each explicit-schema finding stanza anchored by its clickable
    // location. In the audit view, descriptor details follow findings rather
    // than preceding the first one; the concise view omits rule contracts.
    writeln!(output, "\nAudit details").map_err(map_io_error)?;
    for rule in report.rules() {
        write_rule_detail(&mut output, rule)?;
    }
    for review in report
        .suppressions()
        .iter()
        .filter(|review| !review.applied() || review.result_omitted())
    {
        write_suppression_review(&mut output, review)?;
    }
    for review in report.scope().iter().filter(|review| {
        !review.applied() || review.result_omitted() || review.entry().excludes_roots()
    }) {
        write_scope_review(&mut output, review)?;
    }
    write_inline_suppressions(&mut output, report)?;
    if let Some(review) = report.baseline() {
        write_baseline_review(&mut output, review)?;
    }
    if let Some(review) = report.incremental() {
        write_incremental_review(&mut output, review)?;
    }
    write_summary(&mut output, report)?;

    output.flush().map_err(map_io_error)?;
    Ok(output.bytes_written())
}

fn write_report_header<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    let active_findings = report
        .runs()
        .iter()
        .flat_map(PolicyRun::findings)
        .filter(|finding| !finding.is_accepted())
        .count();
    writeln!(
        output,
        "{active_findings} finding{} | Analysis {}",
        plural_suffix(active_findings),
        if report_analysis_complete(report) {
            "complete"
        } else {
            "incomplete"
        },
    )
    .map_err(map_io_error)
}

fn report_analysis_complete(report: &PolicyReportDocument) -> bool {
    !report.runs().is_empty()
        && report
            .runs()
            .iter()
            .all(|run| run.completion().is_exhaustive())
        && report.diagnostics().is_empty()
        && !report.diagnostics_truncated()
}

fn scope_requires_complete_notice(scope: Option<&PolicyRunScope>) -> bool {
    matches!(
        scope,
        Some(scope)
            if scope.kind() == PolicyRunScopeKind::SelectedRoots
                || scope.is_resident_workspace_fallback()
    )
}

fn report_has_analysis_warnings(report: &PolicyReportDocument) -> bool {
    report.rules().iter().any(rule_has_schema_inference)
        || !report.diagnostics().is_empty()
        || report.diagnostics_truncated()
        || report.runs().iter().any(|run| {
            !run.diagnostics().is_empty()
                || run.diagnostics_truncated()
                || (!matches!(run.completion(), PolicyRunCompletion::NotRun { .. })
                    && (!run.completion().is_exhaustive()
                        || scope_requires_complete_notice(run.scope())))
                || !run.obligations().is_empty()
                || run.obligations_truncated()
        })
}

fn write_verbose_dependency_models<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    writeln!(output, "\nDependency models").map_err(map_io_error)?;
    let Some(review) = report.packs() else {
        return writeln!(output, "  Not reported.").map_err(map_io_error);
    };
    writeln!(
        output,
        "  Document: {}",
        escape_terminal_text(review.document_path())
    )
    .map_err(map_io_error)?;
    let (mode, coverage, ecosystems) = dependency_pack_labels(review);
    writeln!(output, "  Coverage: {}", coverage).map_err(map_io_error)?;
    writeln!(output, "  Mode: {}; ecosystems: {}", mode, ecosystems,).map_err(map_io_error)?;
    for decision in review.decisions() {
        write!(
            output,
            "  Decision: {} = {}",
            escape_terminal_text(decision.pack()),
            policy_pack_decision_status(decision.status()),
        )
        .map_err(map_io_error)?;
        if let Some(reason) = decision.reason() {
            write!(output, " ({})", escape_terminal_text(reason)).map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
        for summary in decision.summary_matches() {
            writeln!(
                output,
                "    Summary: {} symbol {} matched {} time{}",
                escape_terminal_text(summary.summary_id()),
                escape_terminal_text(summary.symbol()),
                summary.match_count(),
                plural_suffix_u64(summary.match_count()),
            )
            .map_err(map_io_error)?;
        }
        if !decision.summary_matches_complete() {
            writeln!(
                output,
                "    Summary matches incomplete: {}.",
                escape_terminal_text(
                    decision
                        .summary_matches_incomplete_reason()
                        .unwrap_or("read_incomplete")
                ),
            )
            .map_err(map_io_error)?;
        }
        if decision.summary_matches_truncated() {
            writeln!(output, "    Summary matches truncated.").map_err(map_io_error)?;
        }
    }
    if review.decisions_truncated() {
        writeln!(output, "  Decisions truncated.").map_err(map_io_error)?;
    }
    Ok(())
}

fn write_concise_report<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
    color: HumanRenderColor,
) -> Result<(), PolicyRenderError> {
    let visible_findings = report
        .runs()
        .iter()
        .flat_map(PolicyRun::findings)
        .filter(|finding| is_active_finding(report, finding))
        .collect::<Vec<_>>();
    let analysis_complete = report_analysis_complete(report);

    writeln!(
        output,
        "{} finding{} | Analysis {}",
        visible_findings.len(),
        plural_suffix(visible_findings.len()),
        if analysis_complete {
            "complete"
        } else {
            "incomplete"
        },
    )
    .map_err(map_io_error)?;

    writeln!(output, "\nFindings").map_err(map_io_error)?;
    if visible_findings.is_empty() {
        writeln!(output, "  No findings reported.").map_err(map_io_error)?;
        if !analysis_complete {
            writeln!(
                output,
                "  Incomplete coverage: zero findings does not establish that the code is safe."
            )
            .map_err(map_io_error)?;
        } else if report.runs().iter().any(|run| {
            matches!(
                run.scope(),
                Some(scope) if scope.kind() == PolicyRunScopeKind::SelectedRoots
            )
        }) {
            writeln!(
                output,
                "  Selected-roots coverage: findings are reported by primary location in the selected files."
            )
            .map_err(map_io_error)?;
        }
    } else {
        for finding in visible_findings {
            write_concise_finding(output, finding, color)?;
        }
    }
    let suppressed = report
        .suppressions()
        .iter()
        .filter(|review| review.applied())
        .count();
    if suppressed > 0 {
        writeln!(
            output,
            "  Suppressed: {suppressed} finding{}.",
            plural_suffix(suppressed)
        )
        .map_err(map_io_error)?;
    }
    let excluded_roots = report
        .scope()
        .iter()
        .map(crate::PolicyScopeReview::excluded_root_files)
        .sum::<u64>();
    if excluded_roots > 0 {
        writeln!(output, "  Root exclusion matches (scope/policy/file): {excluded_roots}. Dependencies remain visible.")
            .map_err(map_io_error)?;
    }
    let scoped = report
        .runs()
        .iter()
        .flat_map(PolicyRun::findings)
        .filter(|finding| finding.scope().is_some())
        .count();
    if scoped > 0 {
        writeln!(
            output,
            "  Out of scope: {scoped} finding{}.",
            plural_suffix(scoped)
        )
        .map_err(map_io_error)?;
    }
    write_inline_suppressions(output, report)?;
    if let Some(baseline) = report.baseline() {
        writeln!(
            output,
            "  Baseline: {} of {} entries accepted via {}.",
            baseline.applied_count(),
            baseline.entry_count(),
            escape_terminal_text(baseline.document_path()),
        )
        .map_err(map_io_error)?;
    }
    if let Some(diff) = report.diff() {
        if diff.degraded() {
            writeln!(
                output,
                "  Diff base {} has an unreliable aggregate verdict; qualified policy comparisons are retained and unqualified policies use full gating.",
                escape_terminal_text(diff.base_revision()),
            )
            .map_err(map_io_error)?;
        }
        writeln!(
            output,
            "  Diff: {} new, {} persisting, {} fixed against {}; {} unqualified policies.",
            diff.new_count(),
            diff.persisting_count(),
            diff.fixed_count(),
            escape_terminal_text(diff.base_revision()),
            diff.unqualified_policies().len(),
        )
        .map_err(map_io_error)?;
        write_diff_unqualified_policies(output, diff)?;
    }

    write_not_run_policies(output, report)?;
    writeln!(output, "\nAnalysis warnings").map_err(map_io_error)?;
    let mut warning_count = 0_usize;
    if report.rules().iter().any(rule_has_schema_inference) {
        warning_count = warning_count.saturating_add(1);
        write_schema_inference_notes(output, report)?;
    }
    for diagnostic in report.diagnostics() {
        warning_count = warning_count.saturating_add(1);
        writeln!(
            output,
            "  Report [{}] {}: {}",
            diagnostic_severity(diagnostic.severity()),
            report_diagnostic_code(diagnostic.code()),
            escape_terminal_text(diagnostic.message()),
        )
        .map_err(map_io_error)?;
        write_related_location_omissions(
            output,
            "    ",
            diagnostic.omitted_related_locations_lower_bound(),
        )?;
        if let Some(source) = diagnostic.source() {
            write!(
                output,
                "    Source: {}",
                escape_terminal_text(source.as_str())
            )
            .map_err(map_io_error)?;
            if let Some(range) = diagnostic.byte_range() {
                write!(output, ":{}-{}", range.start(), range.end()).map_err(map_io_error)?;
            }
            writeln!(output).map_err(map_io_error)?;
        }
        for related in diagnostic.related() {
            writeln!(
                output,
                "    Related: {}:{}-{}: {}",
                escape_terminal_text(related.source.as_str()),
                related.range.start,
                related.range.end,
                escape_terminal_text(&related.message),
            )
            .map_err(map_io_error)?;
        }
    }
    if report.diagnostics_truncated() {
        warning_count = warning_count.saturating_add(1);
        writeln!(
            output,
            "  Report diagnostics truncated: at least {} omitted; worst severity {}",
            report.omitted_diagnostics_lower_bound(),
            report
                .worst_omitted_diagnostic_severity()
                .map_or("unknown", diagnostic_severity),
        )
        .map_err(map_io_error)?;
    }
    let mut summarized_selector_gaps = false;
    for run in report.runs() {
        if matches!(run.completion(), PolicyRunCompletion::NotRun { .. }) {
            continue;
        }
        let gaps = merged_selector_gaps(run);
        summarized_selector_gaps |= !gaps.is_empty();
        for gap in &gaps {
            warning_count = warning_count.saturating_add(1);
            write_selector_gap(output, run, gap)?;
        }
        for diagnostic in run.diagnostics() {
            if diagnostic.selector_gap().is_some() {
                continue;
            }
            warning_count = warning_count.saturating_add(1);
            write!(
                output,
                "  {} [{}; {}] ",
                escape_terminal_text(run.policy_id().as_str()),
                diagnostic_severity(diagnostic.severity()),
                diagnostic_impact(diagnostic.impact()),
            )
            .map_err(map_io_error)?;
            write_policy_diagnostic_code(output, diagnostic.code())?;
            writeln!(output, ": {}", escape_terminal_text(diagnostic.message()))
                .map_err(map_io_error)?;
            for root in diagnostic
                .exhausted_roots()
                .iter()
                .filter(|root| root.is_budget_refusal())
            {
                writeln!(
                    output,
                    "    Budget: {}",
                    escape_terminal_text(&root.render())
                )
                .map_err(map_io_error)?;
            }
            write_related_location_omissions(
                output,
                "    ",
                diagnostic.omitted_related_locations_lower_bound(),
            )?;
            if diagnostic.rendered_family_count() > 1 {
                writeln!(
                    output,
                    "    Occurrences: {}",
                    diagnostic.rendered_family_count()
                )
                .map_err(map_io_error)?;
            }
            if let Some(primary) = diagnostic.primary() {
                write!(output, "    Location: ").map_err(map_io_error)?;
                write_location(output, primary).map_err(map_io_error)?;
                writeln!(output).map_err(map_io_error)?;
            }
            for related in diagnostic.related() {
                write!(
                    output,
                    "    Related {}: ",
                    location_relationship(related.relationship())
                )
                .map_err(map_io_error)?;
                write_location(output, related.location()).map_err(map_io_error)?;
                if let Some(label) = related.label() {
                    write!(output, " [{}]", escape_terminal_text(label)).map_err(map_io_error)?;
                }
                writeln!(output).map_err(map_io_error)?;
            }
        }
        if !run.completion().is_exhaustive() || scope_requires_complete_notice(run.scope()) {
            warning_count = warning_count.saturating_add(1);
            write!(
                output,
                "  {}: ",
                escape_terminal_text(run.policy_id().as_str())
            )
            .map_err(map_io_error)?;
            write_completion_state(output, run)?;
            if scope_requires_complete_notice(run.scope())
                && let Some(scope) = run.scope()
            {
                write_run_scope(output, scope)?;
            }
            writeln!(output).map_err(map_io_error)?;
            write_gap_sites(output, run.completion())?;
        }
        if run.diagnostics_truncated() {
            warning_count = warning_count.saturating_add(1);
            writeln!(
                output,
                "  {}: diagnostics truncated",
                escape_terminal_text(run.policy_id().as_str())
            )
            .map_err(map_io_error)?;
        }
        if !run.obligations().is_empty() || run.obligations_truncated() {
            warning_count = warning_count.saturating_add(1);
        }
        write_run_obligations(output, run, HumanRenderDetail::Concise)?;
        write_subject_verdicts(output, run)?;
    }
    if summarized_selector_gaps {
        writeln!(
            output,
            "  Incomplete discovery is summarized; use --verbose or --format json for every diagnostic."
        )
        .map_err(map_io_error)?;
    }
    let suppression_reviews = report
        .suppressions()
        .iter()
        .filter(|review| !review.applied() || review.result_omitted())
        .count();
    if suppression_reviews > 0 {
        warning_count = warning_count.saturating_add(1);
        writeln!(
            output,
            "  {suppression_reviews} suppression review{} require attention; use --verbose for identities and reasons.",
            plural_suffix(suppression_reviews),
        )
        .map_err(map_io_error)?;
    }
    let scope_reviews = report
        .scope()
        .iter()
        .filter(|review| !review.applied() || review.result_omitted())
        .count();
    if scope_reviews > 0 {
        warning_count = warning_count.saturating_add(1);
        writeln!(
            output,
            "  {scope_reviews} scope review{} require attention; use --verbose for identities and reasons.",
            plural_suffix(scope_reviews),
        )
        .map_err(map_io_error)?;
    }
    if warning_count == 0 {
        writeln!(output, "  None.").map_err(map_io_error)?;
    }

    writeln!(output, "\nDependency models").map_err(map_io_error)?;
    if let Some(review) = report.packs() {
        writeln!(
            output,
            "  Coverage: {}",
            if review.complete() {
                "complete"
            } else {
                "incomplete"
            }
        )
        .map_err(map_io_error)?;
        writeln!(
            output,
            "  Mode: {}; ecosystems: {}",
            dependency_pack_activation_mode(review.dependency_mode()),
            if review.ecosystems().is_empty() {
                "none".to_owned()
            } else {
                review.ecosystems().join(",")
            },
        )
        .map_err(map_io_error)?;
        let incomplete_evidence = review
            .decisions()
            .iter()
            .filter(|decision| !decision.summary_matches_complete())
            .count();
        if incomplete_evidence > 0 {
            writeln!(
                output,
                "  Summary evidence incomplete for {incomplete_evidence} pack{}; its match counts are withheld.",
                plural_suffix(incomplete_evidence),
            )
            .map_err(map_io_error)?;
        }
        if !review.decisions().is_empty() || review.decisions_truncated() {
            writeln!(output, "  Details: --verbose or --format json").map_err(map_io_error)?;
        }
    } else {
        writeln!(output, "  Not reported.").map_err(map_io_error)?;
    }
    Ok(())
}

fn is_active_finding(report: &PolicyReportDocument, finding: &PolicyFinding) -> bool {
    !finding.is_accepted()
        && !report.diff().is_some_and(|review| {
            review.policy_is_qualified(finding.policy_id())
                && finding
                    .diff()
                    .is_some_and(|diff| diff.disposition() == FindingDiffDisposition::Persisting)
        })
}

fn rule_has_schema_inference(rule: &PolicyRuleDescriptor) -> bool {
    rule.policy_schema().origin == SchemaVersionOrigin::ImplicitCompatible
        || rule
            .selector_schemas()
            .iter()
            .any(|selector| selector.resolution().origin == SchemaVersionOrigin::ImplicitCompatible)
        || rule.endpoint_dependencies().iter().any(|endpoint| {
            matches!(
                endpoint.definition_schema(),
                EndpointDefinitionSchemaResolution::PolicyDocument { resolution }
                    if resolution.origin == SchemaVersionOrigin::ImplicitCompatible
            ) || endpoint_schema_resolutions(endpoint.selector_schemas())
                .iter()
                .any(|resolution| resolution.origin == SchemaVersionOrigin::ImplicitCompatible)
        })
}

fn write_concise_finding<W: Write>(
    output: &mut BoundedWriter<W>,
    finding: &PolicyFinding,
    color: HumanRenderColor,
) -> Result<(), PolicyRenderError> {
    write!(output, "  ").map_err(map_io_error)?;
    write_severity_marker(output, finding.severity(), color)?;
    writeln!(
        output,
        " {}: {}",
        escape_terminal_text(finding.policy_id().as_str()),
        escape_terminal_text(finding.message()),
    )
    .map_err(map_io_error)?;
    if let Some(attribution) = finding.model_attribution() {
        writeln!(
            output,
            "    May depend on approximate model evidence (active pack)."
        )
        .map_err(map_io_error)?;
        if attribution.omitted_at_least > 0 {
            writeln!(
                output,
                "    +at least {} more contributors",
                attribution.omitted_at_least
            )
            .map_err(map_io_error)?;
        }
    }
    write!(output, "    Location: ").map_err(map_io_error)?;
    write_location(output, finding.primary()).map_err(map_io_error)?;
    if let Some(symbol) = concise_terminal_symbol(finding) {
        write!(output, "  {}", escape_terminal_text(symbol)).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)?;
    writeln!(
        output,
        "    Certainty: {}; proof: {}; completeness: {}",
        finding.certainty().label(),
        finding.proof().state().label(),
        finding.completeness().label(),
    )
    .map_err(map_io_error)?;
    if let FindingCompleteness::Partial { reasons } = finding.completeness() {
        write!(output, "    Incomplete because:").map_err(map_io_error)?;
        for reason in reasons {
            write!(output, " {}", reason.label()).map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
    }
    write_value_type_barrier_notes(output, finding)?;
    if let Some(path) = finding.display_path() {
        writeln!(output).map_err(map_io_error)?;
        write_concise_display_path(output, path)?;

        write_concise_display_alternatives(
            output,
            path.omitted_alternative_paths_lower_bound(),
            path.alternatives_truncated(),
            path.omitted_witnesses_lower_bound(),
        )?;
    } else if let Some(witness) = finding.witnesses().first() {
        writeln!(output).map_err(map_io_error)?;
        write_concise_witness(output, finding, witness)?;

        write_concise_alternate_paths(
            output,
            finding.witnesses().len().saturating_sub(1),
            finding.witnesses_truncated(),
            finding.omitted_witnesses_lower_bound(),
        )?;
    }
    writeln!(output).map_err(map_io_error)
}

fn write_concise_table_row<W: Write>(
    output: &mut BoundedWriter<W>,
    index: usize,
    kind: &str,
    location: Option<&PolicySourceLocation>,
    label: &str,
) -> Result<(), PolicyRenderError> {
    write!(output, "    {index:<3} {kind:<12} ").map_err(map_io_error)?;
    if let Some(location) = location {
        write_location(output, location).map_err(map_io_error)?;
    } else {
        write!(output, "-").map_err(map_io_error)?;
    }
    writeln!(output, "  {}", escape_terminal_text(label)).map_err(map_io_error)
}

fn write_concise_display_path<W: Write>(
    output: &mut BoundedWriter<W>,
    path: &TaintDisplayPath,
) -> Result<(), PolicyRenderError> {
    writeln!(output, "    #   Kind         Location  Code / symbol").map_err(map_io_error)?;
    for (index, step) in path.steps().iter().enumerate() {
        write_concise_table_row(
            output,
            index + 1,
            step.kind().label(),
            Some(step.location()),
            step.label(),
        )?;
    }
    if path.omitted_meaningful_steps() > 0 {
        writeln!(
            output,
            "    {} meaningful display stage{} omitted; use --verbose for retained evidence",
            path.omitted_meaningful_steps(),
            plural_suffix_u64(path.omitted_meaningful_steps()),
        )
        .map_err(map_io_error)?;
    }
    if path.canonical_incomplete() {
        writeln!(
            output,
            "    canonical path is incomplete; use --verbose for retained evidence"
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn write_concise_display_alternatives<W: Write>(
    output: &mut BoundedWriter<W>,
    omitted_alternative_paths_lower_bound: u64,
    alternatives_truncated: bool,
    omitted_witnesses_lower_bound: u64,
) -> Result<(), PolicyRenderError> {
    if omitted_alternative_paths_lower_bound > 0 {
        writeln!(
            output,
            "    {} distinct alternate path{} omitted; use --verbose for retained evidence",
            omitted_alternative_paths_lower_bound,
            plural_suffix_u64(omitted_alternative_paths_lower_bound),
        )
        .map_err(map_io_error)?;
    }
    if alternatives_truncated {
        debug_assert!(omitted_witnesses_lower_bound > 0);
        writeln!(
            output,
            "    at least {} canonical witness{} omitted; additional display paths may be unavailable",
            omitted_witnesses_lower_bound,
            plural_suffix_u64(omitted_witnesses_lower_bound),
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn write_concise_alternate_paths<W: Write>(
    output: &mut BoundedWriter<W>,
    retained_alternates: usize,
    witnesses_truncated: bool,
    omitted_witnesses_lower_bound: u64,
) -> Result<(), PolicyRenderError> {
    let alternate_lower_bound = u64::try_from(retained_alternates)
        .unwrap_or(u64::MAX)
        .saturating_add(omitted_witnesses_lower_bound);
    if alternate_lower_bound == 0 {
        return Ok(());
    }
    write!(output, "    ").map_err(map_io_error)?;
    if witnesses_truncated {
        write!(output, "at least ").map_err(map_io_error)?;
    }
    writeln!(
        output,
        "{} alternate path{} omitted; use --verbose for retained evidence",
        alternate_lower_bound,
        plural_suffix_u64(alternate_lower_bound),
    )
    .map_err(map_io_error)
}

fn write_concise_witness<W: Write>(
    output: &mut BoundedWriter<W>,
    finding: &PolicyFinding,
    witness: &BoundedWitness,
) -> Result<(), PolicyRenderError> {
    // Flow findings retain the same display path as taint findings, so the
    // concise table gets the same terminal row; only its label changes.
    let taint_sink = match finding.analysis_type() {
        PolicyAnalysisType::Taint => Some((
            finding.primary(),
            concise_terminal_symbol(finding).unwrap_or("taint sink"),
        )),
        PolicyAnalysisType::Flow => Some((
            finding.primary(),
            concise_terminal_symbol(finding).unwrap_or("flow observation"),
        )),
        PolicyAnalysisType::Match
        | PolicyAnalysisType::Typestate
        | PolicyAnalysisType::Assertion => None,
    };
    write_concise_witness_rows(output, witness, taint_sink)
}

fn write_concise_witness_rows<W: Write>(
    output: &mut BoundedWriter<W>,
    witness: &BoundedWitness,
    taint_sink: Option<(&PolicySourceLocation, &str)>,
) -> Result<(), PolicyRenderError> {
    writeln!(output, "    #   Kind         Location  Code / symbol").map_err(map_io_error)?;
    let retained_step_limit = MAX_CONCISE_WITNESS_STEPS - usize::from(taint_sink.is_some());
    for (index, step) in witness.steps().iter().take(retained_step_limit).enumerate() {
        write_concise_table_row(
            output,
            index + 1,
            step.kind().label(),
            step.location(),
            step.label(),
        )?;
    }
    if let Some((location, label)) = taint_sink {
        write_concise_table_row(
            output,
            witness.steps().len() + 1,
            "sink",
            Some(location),
            label,
        )?;
    }

    let renderer_omissions = witness.steps().len().saturating_sub(retained_step_limit);
    let omitted_lower_bound = u64::try_from(renderer_omissions)
        .unwrap_or(u64::MAX)
        .saturating_add(witness.omitted_steps_lower_bound());
    if omitted_lower_bound > 0 {
        writeln!(
            output,
            "    at least {} witness step{} omitted; use --verbose for retained evidence",
            omitted_lower_bound,
            plural_suffix_u64(omitted_lower_bound),
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn write_severity_marker<W: Write>(
    output: &mut BoundedWriter<W>,
    severity: FindingSeverity,
    color: HumanRenderColor,
) -> Result<(), PolicyRenderError> {
    if color == HumanRenderColor::Plain {
        return write!(output, "[{}]", severity.label()).map_err(map_io_error);
    }
    let symbol = match severity {
        FindingSeverity::Unrated => "?",
        FindingSeverity::Note => "ℹ",
        FindingSeverity::Warning => "⚠",
        FindingSeverity::Error => "✖",
    };
    write!(output, "{}{symbol}\u{001B}[0m", severity_ansi(severity)).map_err(map_io_error)
}

fn concise_terminal_symbol(finding: &PolicyFinding) -> Option<&str> {
    let PolicyFindingEvidence::Match { evidence } = finding.evidence() else {
        return None;
    };
    match evidence.terminal() {
        PolicyQueryResultRef::Declaration { fq_name, .. } => Some(fq_name),
        PolicyQueryResultRef::ReferenceSite { target_fq_name, .. } => Some(target_fq_name),
        PolicyQueryResultRef::ReferenceEdge { target_fq_name, .. } => Some(target_fq_name),
        PolicyQueryResultRef::CallSite { callee_fq_name, .. } => Some(callee_fq_name),
        _ => None,
    }
}

fn write_value_type_barrier_notes<W: Write>(
    output: &mut BoundedWriter<W>,
    finding: &PolicyFinding,
) -> Result<(), PolicyRenderError> {
    for note in finding.value_type_barrier_notes().entries() {
        writeln!(output, "    {}", escape_terminal_text(&note.message())).map_err(map_io_error)?;
    }
    if finding.value_type_barrier_notes().omitted_lower_bound() > 0 {
        writeln!(
            output,
            "    Barrier notes truncated; at least {} omitted.",
            finding.value_type_barrier_notes().omitted_lower_bound()
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

/// How a witness source reached its field, as the report states it.
struct AdmittedPatternRoute<'a> {
    constructor: &'a str,
    /// `[written, (the import the file wrote,) route, declaration]`.
    import_chain: &'a [String],
    import_chain_truncated: bool,
    import_route_complete: bool,
    position: u32,
}

/// Name how a witness source reached its field: the path as written, the
/// import the file wrote when that differs from the route, the resolved route
/// (the entry before the declaration) when it differs from the declaration, and
/// whether the route was shortened or is not fully shown.
fn write_admitted_pattern_note<W: Write>(
    output: &mut W,
    note: &AdmittedPatternRoute<'_>,
) -> Result<(), PolicyRenderError> {
    let chain = note.import_chain;
    let constructor = note.constructor;
    let written = chain.first().map(String::as_str).unwrap_or(constructor);
    let route = chain
        .len()
        .checked_sub(2)
        .and_then(|index| chain.get(index))
        .map(String::as_str)
        .unwrap_or(constructor);
    // A fourth entry is the import the file wrote, between the written
    // spelling and the resolved route.
    let hop = (chain.len() >= 4).then(|| chain[1].as_str());
    write!(output, " (admitted via {}", escape_terminal_text(written)).map_err(map_io_error)?;
    if let Some(hop) = hop {
        write!(output, " imported as {}", escape_terminal_text(hop)).map_err(map_io_error)?;
    }
    write!(
        output,
        " field {} ({}",
        note.position,
        escape_terminal_text(constructor)
    )
    .map_err(map_io_error)?;
    if route != constructor {
        write!(output, ", re-exported as {}", escape_terminal_text(route)).map_err(map_io_error)?;
    }
    write!(output, "))").map_err(map_io_error)?;
    if note.import_chain_truncated {
        write!(output, " [import route shortened]").map_err(map_io_error)?;
    }
    if !note.import_route_complete {
        write!(output, " [import route incomplete]").map_err(map_io_error)?;
    }
    Ok(())
}

fn write_finding<W: Write>(
    output: &mut BoundedWriter<W>,
    finding: &PolicyFinding,
    color: HumanRenderColor,
) -> Result<(), PolicyRenderError> {
    write_location(output, finding.primary()).map_err(map_io_error)?;
    write!(output, ": ").map_err(map_io_error)?;
    write_verbose_severity(output, finding.severity(), color)?;
    writeln!(
        output,
        " {}: {}",
        escape_terminal_text(finding.policy_id().as_str()),
        escape_terminal_text(finding.message()),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "  finding: {} ({})",
        finding.id(),
        identity_stability(finding.identity_stability()),
    )
    .map_err(map_io_error)?;
    write_value_type_barrier_notes(output, finding)?;
    if let Some(suppression) = finding.suppression() {
        write_applied_suppression(
            output,
            suppression.decision(),
            suppression.policy_hash_state(),
        )?;
    }
    if let Some(inline) = finding.inline_suppression() {
        writeln!(
            output,
            "  inline: accepted by the directive on line {}",
            inline.line()
        )
        .map_err(map_io_error)?;
        if let Some(reason) = inline.reason() {
            writeln!(output, "  inline reason: {}", escape_terminal_text(reason))
                .map_err(map_io_error)?;
        }
    }
    if let Some(scope) = finding.scope() {
        writeln!(
            output,
            "  scope: accepted via {}",
            escape_terminal_text(scope.path()),
        )
        .map_err(map_io_error)?;
        writeln!(
            output,
            "  scope reason: {}",
            escape_terminal_text(scope.reason()),
        )
        .map_err(map_io_error)?;
    }
    if let Some(baseline) = finding.baseline() {
        writeln!(
            output,
            "  baseline: accepted {} (policy hash {})",
            baseline.accepted_at(),
            suppression_policy_hash_state(baseline.policy_hash_state()),
        )
        .map_err(map_io_error)?;
        writeln!(
            output,
            "  baseline reason: {}",
            escape_terminal_text(baseline.reason()),
        )
        .map_err(map_io_error)?;
        if let Some(accepted_by) = baseline.accepted_by() {
            writeln!(
                output,
                "  baseline accepted by: {}",
                escape_terminal_text(accepted_by),
            )
            .map_err(map_io_error)?;
        }
    }
    if let Some(diff) = finding.diff() {
        writeln!(
            output,
            "  diff: {}{}",
            diff_disposition(diff.disposition()),
            if diff.weak_identity() {
                " (weak identity)"
            } else {
                ""
            },
        )
        .map_err(map_io_error)?;
    }
    writeln!(
        output,
        "  analysis: {} ({}, {})",
        finding.analysis_type().label(),
        finding.certainty().label(),
        finding.completeness().label(),
    )
    .map_err(map_io_error)?;
    if let FindingCompleteness::Partial { reasons } = finding.completeness() {
        write!(output, "  finding incomplete:").map_err(map_io_error)?;
        for reason in reasons {
            write!(output, " {}", reason.label()).map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
    }
    write_evidence_summary(output, finding)?;
    if let Some(attribution) = finding.model_attribution() {
        // The marker is conservative: a union across source groups or taint
        // classes can mark a finding the approximate model did not cause.
        writeln!(
            output,
            "  may depend on approximate model evidence (active pack)"
        )
        .map_err(map_io_error)?;
        for contributor in &attribution.contributors {
            writeln!(
                output,
                "    {:?}: {} / {} (built from {}, resolved {}, {}; kinds {}; rule {}@{})",
                contributor.role,
                escape_terminal_text(&contributor.pack_digest),
                escape_terminal_text(&contributor.record_id),
                escape_terminal_text(&contributor.built_from),
                escape_terminal_text(&contributor.resolved),
                escape_terminal_text(&contributor.direction),
                contributor
                    .mismatch_kinds
                    .iter()
                    .map(|kind| escape_terminal_text(kind).to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                escape_terminal_text(&contributor.selection_rule_id),
                contributor.selection_rule_version,
            )
            .map_err(map_io_error)?;
        }
        if attribution.omitted_at_least > 0 {
            writeln!(
                output,
                "    and at least {} more contributors",
                attribution.omitted_at_least
            )
            .map_err(map_io_error)?;
        } else if !attribution.contributors_complete {
            writeln!(output, "    contributor list may be incomplete").map_err(map_io_error)?;
        }
    }
    write_evidence_detail(output, finding.evidence())?;
    write_certainty_detail(output, finding.certainty())?;
    write_proof_detail(output, finding.proof())?;
    write_classification(output, finding.classification())?;

    for related in finding.related() {
        write!(
            output,
            "  related {}: ",
            location_relationship(related.relationship())
        )
        .map_err(map_io_error)?;
        write_location(output, related.location()).map_err(map_io_error)?;
        if !related.evidence_refs().is_empty() {
            write!(output, " [evidence").map_err(map_io_error)?;
            for evidence in related.evidence_refs() {
                write!(output, " {}", escape_terminal_text(evidence.as_str()))
                    .map_err(map_io_error)?;
            }
            write!(output, "]").map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
    }
    if finding.related_truncated() {
        writeln!(
            output,
            "  related locations truncated: {}{} omitted",
            match finding.related_locations_omitted().exactness() {
                brokk_bifrost_core::omission::OmissionExactness::Exact => "",
                brokk_bifrost_core::omission::OmissionExactness::LowerBound => "at least ",
            },
            finding.related_locations_omitted().count(),
        )
        .map_err(map_io_error)?;
    }

    if let Some(risk) = finding.organizational_risk() {
        write_organizational_risk(output, risk)?;
    }

    writeln!(output, "  proof: {}", finding.proof().state().label()).map_err(map_io_error)?;
    for witness in finding.witnesses() {
        writeln!(
            output,
            "  witness {} ({} step{}, {} retained bytes{}):",
            escape_terminal_text(witness.id().as_str()),
            witness.steps().len(),
            plural_suffix(witness.steps().len()),
            witness.retained_bytes(),
            if witness.truncated() {
                ", truncated"
            } else {
                ""
            },
        )
        .map_err(map_io_error)?;
        for step in witness.steps() {
            write!(
                output,
                "    {}: {}",
                step.kind().label(),
                escape_terminal_text(step.label()),
            )
            .map_err(map_io_error)?;
            if let Some(location) = step.location() {
                write!(output, " at ").map_err(map_io_error)?;
                write_location(output, location).map_err(map_io_error)?;
            }
            write_evidence_refs_suffix(output, step.evidence_refs())?;
            if let Some(crate::finding::WitnessStepProvenance::AdmittedPatternProjection {
                constructor,
                import_chain,
                import_chain_truncated,
                import_route_complete,
                position,
                ..
            }) = step.provenance()
            {
                write_admitted_pattern_note(
                    output,
                    &AdmittedPatternRoute {
                        constructor,
                        import_chain,
                        import_chain_truncated: *import_chain_truncated,
                        import_route_complete: *import_route_complete,
                        position: *position,
                    },
                )?;
            }
            writeln!(output).map_err(map_io_error)?;
        }
        if witness.truncated() {
            writeln!(
                output,
                "    at least {} witness step{} omitted",
                witness.omitted_steps_lower_bound(),
                plural_suffix_u64(witness.omitted_steps_lower_bound()),
            )
            .map_err(map_io_error)?;
        }
    }
    if finding.witnesses_truncated() {
        writeln!(
            output,
            "  witnesses truncated: at least {} omitted",
            finding.omitted_witnesses_lower_bound(),
        )
        .map_err(map_io_error)?;
    }
    if finding.evidence_refs_truncated() {
        writeln!(
            output,
            "  evidence references truncated: at least {} omitted",
            finding.omitted_evidence_refs_lower_bound(),
        )
        .map_err(map_io_error)?;
    }

    if let Some(cvss) = finding.cvss() {
        for variant in cvss.variants() {
            let selected = cvss.selected_for_display() == Some(variant.id());
            match variant.assessment() {
                CvssAssessment::Scored {
                    nomenclature,
                    vector,
                    components,
                    ..
                } => {
                    let component = named_cvss_component(components, *nomenclature)?;
                    writeln!(
                        output,
                        "  cvss variant {}{}: {} {:.1} {} {}",
                        variant.id(),
                        if selected { " [selected]" } else { "" },
                        cvss_nomenclature(*nomenclature),
                        component.score(),
                        cvss_severity(component.severity()),
                        escape_terminal_text(vector),
                    )
                    .map_err(map_io_error)?;
                }
                CvssAssessment::Unscored {
                    missing_base_metrics,
                    reasons,
                    ..
                } => {
                    writeln!(
                        output,
                        "  cvss variant {}: unscored ({} missing base metric{}; {} reason{})",
                        variant.id(),
                        missing_base_metrics.len(),
                        plural_suffix(missing_base_metrics.len()),
                        reasons.len(),
                        plural_suffix(reasons.len()),
                    )
                    .map_err(map_io_error)?;
                }
            }
            write_cvss_variant_detail(output, variant)?;
        }
        if let Some(rationale) = cvss.selection_rationale() {
            writeln!(
                output,
                "  cvss selection: {}",
                escape_terminal_text(rationale),
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_applied_suppression<W: Write>(
    output: &mut BoundedWriter<W>,
    decision: &PolicySuppressionDecision,
    policy_hash_state: PolicySuppressionPolicyHashState,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "  suppression: accepted (policy hash {})",
        suppression_policy_hash_state(policy_hash_state),
    )
    .map_err(map_io_error)?;
    write_suppression_decision(output, decision)
}

fn write_suppression_review<W: Write>(
    output: &mut BoundedWriter<W>,
    review: &PolicySuppressionReview,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "suppression review: {} finding {}",
        escape_terminal_text(review.policy_id().as_str()),
        review.finding_id(),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "  disposition: match {}; temporal {}; policy hash {}; applied {}; orphan {}; result omitted {}",
        suppression_match_state(review.match_state()),
        suppression_temporal_state(review.temporal_state()),
        suppression_policy_hash_state(review.policy_hash_state()),
        yes_no(review.applied()),
        suppression_orphan_state(review.orphan_state()),
        yes_no(review.result_omitted()),
    )
    .map_err(map_io_error)?;
    if !review.rekey_candidates().is_empty() {
        write!(output, "  re-key candidates:").map_err(map_io_error)?;
        for candidate in review.rekey_candidates() {
            write!(output, " {candidate}").map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
    }
    write_suppression_decision(output, review.decision())
}

/// The inline-accepted finding count, then every directive that accepted
/// nothing, with what to do about it.
fn write_inline_suppressions<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    let Some(review) = report.inline_suppressions() else {
        return Ok(());
    };
    let accepted = report
        .runs()
        .iter()
        .flat_map(PolicyRun::findings)
        .filter(|finding| finding.inline_suppression().is_some())
        .count();
    if accepted > 0 {
        writeln!(
            output,
            "  Accepted inline: {accepted} finding{}.",
            plural_suffix(accepted)
        )
        .map_err(map_io_error)?;
    }
    for entry in review
        .entries()
        .iter()
        .filter(|entry| entry.state() != crate::PolicyInlineSuppressionState::Applied)
    {
        let what = match entry.state() {
            crate::PolicyInlineSuppressionState::Applied => unreachable!("filtered above"),
            crate::PolicyInlineSuppressionState::Unused => {
                "matches no finding; remove it or move it above the finding's line"
            }
            crate::PolicyInlineSuppressionState::MissingReason => {
                "accepts nothing: a blanket directive needs a reason after `--`"
            }
            crate::PolicyInlineSuppressionState::Malformed => "accepts nothing: malformed",
        };
        writeln!(
            output,
            "  {}:{}: `{}: ignore` directive {what}",
            escape_terminal_text(entry.path()),
            entry.line(),
            escape_terminal_text(review.prefix().as_str()),
        )
        .map_err(map_io_error)?;
        if let Some(detail) = entry.detail() {
            writeln!(output, "    {}", escape_terminal_text(detail)).map_err(map_io_error)?;
        }
    }
    if review.omitted_entries() > 0 {
        writeln!(
            output,
            "  {} more inline directives were not listed.",
            review.omitted_entries()
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn write_scope_review<W: Write>(
    output: &mut BoundedWriter<W>,
    review: &crate::PolicyScopeReview,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "scope review: {}",
        escape_terminal_text(review.entry().path()),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "  disposition: matched {} finding{}; applied {}; result omitted {}",
        review.matched_findings(),
        plural_suffix(usize::try_from(review.matched_findings()).unwrap_or(usize::MAX)),
        yes_no(review.applied()),
        yes_no(review.result_omitted()),
    )
    .map_err(map_io_error)?;
    if review.entry().excludes_roots() {
        writeln!(
            output,
            "  excluded analysis root files (policy/file pairs): {}",
            review.excluded_root_files(),
        )
        .map_err(map_io_error)?;
    }
    writeln!(
        output,
        "  scope reason: {}",
        escape_terminal_text(review.entry().reason()),
    )
    .map_err(map_io_error)
}

fn write_baseline_review<W: Write>(
    output: &mut BoundedWriter<W>,
    review: &crate::PolicyBaselineReview,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "baseline review: {}",
        escape_terminal_text(review.document_path()),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "  disposition: {} entries; applied {}; claimed {}; not strong {}; stale {}; not evaluated {}; incomplete {}; drifted {}; results omitted {}",
        review.entry_count(),
        review.applied_count(),
        review.claimed_count(),
        review.not_strong_count(),
        review.stale_count(),
        review.policy_not_evaluated_count(),
        review.policy_incomplete_count(),
        review.drifted_count(),
        review.result_omitted_count(),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "  baseline reason: {}",
        escape_terminal_text(review.reason()),
    )
    .map_err(map_io_error)?;
    write!(output, "  accepted: {}", review.accepted_at()).map_err(map_io_error)?;
    if let Some(accepted_by) = review.accepted_by() {
        write!(output, " by {}", escape_terminal_text(accepted_by)).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)?;
    for entry in review.entries() {
        writeln!(
            output,
            "  entry: {} finding {} ({}, policy hash {})",
            escape_terminal_text(entry.policy_id().as_str()),
            entry.finding_id(),
            baseline_match_state(entry.match_state()),
            suppression_policy_hash_state(entry.policy_hash_state()),
        )
        .map_err(map_io_error)?;
    }
    if review.entries_truncated() {
        writeln!(
            output,
            "  entries truncated: the counts above stay exact over the complete document"
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn baseline_match_state(value: crate::PolicyBaselineMatchState) -> &'static str {
    use crate::PolicyBaselineMatchState as State;
    match value {
        State::StrongFinding => "strong finding",
        State::FindingClaimed => "claimed by suppression or scope",
        State::CurrentFindingNotStrong => "current finding not strong",
        State::FindingAbsent => "finding absent (stale)",
        State::PolicyNotEvaluated => "policy not evaluated",
        State::PolicyIncomplete => "policy incomplete",
    }
}

fn write_suppression_decision<W: Write>(
    output: &mut BoundedWriter<W>,
    decision: &PolicySuppressionDecision,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "  suppression reason: {}",
        escape_terminal_text(decision.reason()),
    )
    .map_err(map_io_error)?;
    write!(output, "  accepted: {}", decision.accepted_at()).map_err(map_io_error)?;
    if let Some(accepted_by) = decision.accepted_by() {
        write!(output, " by {}", escape_terminal_text(accepted_by)).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)?;
    match decision.policy_hash_at_acceptance() {
        Some(hash) => writeln!(output, "  accepted policy hash: {hash}"),
        None => writeln!(output, "  accepted policy hash: unknown"),
    }
    .map_err(map_io_error)?;
    match decision.expires_at() {
        Some(expires_at) => writeln!(output, "  expires: {expires_at}"),
        None => writeln!(output, "  expires: never"),
    }
    .map_err(map_io_error)
}

fn write_verbose_severity<W: Write>(
    output: &mut BoundedWriter<W>,
    severity: FindingSeverity,
    color: HumanRenderColor,
) -> Result<(), PolicyRenderError> {
    let label = severity.label();
    if color == HumanRenderColor::Plain {
        return write!(output, "[{label}]").map_err(map_io_error);
    }
    write!(output, "{}[{label}]\u{001B}[0m", severity_ansi(severity)).map_err(map_io_error)
}

fn severity_ansi(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Unrated => "\u{001B}[37m",
        FindingSeverity::Note => "\u{001B}[36m",
        FindingSeverity::Warning => "\u{001B}[33m",
        FindingSeverity::Error => "\u{001B}[31m",
    }
}

fn write_schema_inference_notes<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    for rule in report.rules() {
        let policy_inferred =
            rule.policy_schema().origin == SchemaVersionOrigin::ImplicitCompatible;
        let inferred_rql_versions =
            normalized_inferred_versions(rule.selector_schemas().iter().filter_map(|selector| {
                (selector.resolution().origin == SchemaVersionOrigin::ImplicitCompatible)
                    .then_some(selector.resolution().version)
            }));
        let inferred_endpoint_policy_versions = normalized_inferred_versions(
            rule.endpoint_dependencies().iter().filter_map(|endpoint| {
                let EndpointDefinitionSchemaResolution::PolicyDocument { resolution } =
                    endpoint.definition_schema()
                else {
                    return None;
                };
                (resolution.origin == SchemaVersionOrigin::ImplicitCompatible)
                    .then_some(resolution.version)
            }),
        );
        let inferred_endpoint_rql_versions = normalized_inferred_versions(
            rule.endpoint_dependencies().iter().flat_map(|endpoint| {
                endpoint_schema_resolutions(endpoint.selector_schemas())
                    .into_iter()
                    .filter_map(|resolution| {
                        (resolution.origin == SchemaVersionOrigin::ImplicitCompatible)
                            .then_some(resolution.version)
                    })
            }),
        );

        let mut phrases = Vec::with_capacity(4);
        if policy_inferred {
            phrases.push(("policy schema", vec![rule.policy_schema().version]));
        }
        if !inferred_rql_versions.is_empty() {
            phrases.push(("RQL schema", inferred_rql_versions));
        }
        if !inferred_endpoint_policy_versions.is_empty() {
            phrases.push(("endpoint policy schema", inferred_endpoint_policy_versions));
        }
        if !inferred_endpoint_rql_versions.is_empty() {
            phrases.push(("endpoint RQL schema", inferred_endpoint_rql_versions));
        }
        if phrases.is_empty() {
            continue;
        }

        write!(
            output,
            "note: policy {} inferred ",
            escape_terminal_text(rule.policy_id().as_str()),
        )
        .map_err(map_io_error)?;
        for (index, (label, versions)) in phrases.iter().enumerate() {
            if index > 0 {
                if index + 1 == phrases.len() {
                    write!(output, " and ").map_err(map_io_error)?;
                } else {
                    write!(output, ", ").map_err(map_io_error)?;
                }
            }
            if versions.len() == 1 {
                write!(output, "{label} {}", versions[0]).map_err(map_io_error)?;
            } else {
                write!(output, "{label}s ").map_err(map_io_error)?;
                for (version_index, version) in versions.iter().enumerate() {
                    if version_index > 0 {
                        write!(output, ", ").map_err(map_io_error)?;
                    }
                    write!(output, "{version}").map_err(map_io_error)?;
                }
            }
        }
        writeln!(output).map_err(map_io_error)?;
    }
    Ok(())
}

fn normalized_inferred_versions(values: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut values = values.collect::<Vec<_>>();
    values.sort_unstable();
    values.dedup();
    values
}

fn endpoint_schema_resolutions(
    schemas: &ResolvedEndpointSelectorSchemas,
) -> Vec<SchemaVersionResolution> {
    match schemas {
        ResolvedEndpointSelectorSchemas::Query(resolution) => vec![*resolution],
    }
}

fn write_rule_detail<W: Write>(
    output: &mut BoundedWriter<W>,
    rule: &PolicyRuleDescriptor,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "policy rule: {} ({})",
        escape_terminal_text(rule.policy_id().as_str()),
        escape_terminal_text(rule.name()),
    )
    .map_err(map_io_error)?;
    writeln!(output, "  policy hash: {}", rule.policy_hash()).map_err(map_io_error)?;
    writeln!(output, "  analysis type: {}", rule.analysis_type().label()).map_err(map_io_error)?;
    write_schema_resolution(output, "  policy schema", rule.policy_schema())?;
    for selector in rule.selector_schemas() {
        write!(
            output,
            "  selector schema {}: ",
            escape_terminal_text(selector.path().as_str()),
        )
        .map_err(map_io_error)?;
        write_schema_resolution_value(output, selector.resolution())?;
        writeln!(output).map_err(map_io_error)?;
    }
    if rule.endpoint_dependencies().is_empty() {
        writeln!(output, "  endpoint dependencies: none").map_err(map_io_error)?;
    } else {
        for endpoint in rule.endpoint_dependencies() {
            write_endpoint_dependency(output, endpoint)?;
        }
    }
    if rule.match_directory_manifests().is_empty() {
        writeln!(output, "  match directories: none").map_err(map_io_error)?;
    } else {
        for manifest in rule.match_directory_manifests() {
            write_match_directory_manifest(output, manifest)?;
        }
    }
    if rule.endpoint_set_dependencies().is_empty() {
        writeln!(output, "  endpoint-set dependencies: none").map_err(map_io_error)?;
    } else {
        for dependency in rule.endpoint_set_dependencies() {
            write_endpoint_set_dependency(output, dependency)?;
        }
    }
    if rule.precedence_manifest().edges.is_empty() {
        writeln!(output, "  precedence: none").map_err(map_io_error)?;
    } else {
        for edge in &rule.precedence_manifest().edges {
            write_precedence_edge(output, edge)?;
        }
    }
    match rule.message() {
        PolicyMessageSpec::Static { text } => {
            writeln!(output, "  message: static - {}", escape_terminal_text(text),)
                .map_err(map_io_error)?
        }
        PolicyMessageSpec::Generated { .. } => {
            writeln!(output, "  message: generated can_reach").map_err(map_io_error)?;
        }
    }
    write!(output, "  severity: ").map_err(map_io_error)?;
    match rule.severity() {
        PolicySeveritySpec::Fixed { level } => {
            writeln!(output, "fixed {}", level.label()).map_err(map_io_error)?;
        }
        PolicySeveritySpec::Unrated => {
            writeln!(output, "unrated").map_err(map_io_error)?;
        }
        PolicySeveritySpec::Cvss { when_unscored } => {
            writeln!(output, "cvss (when unscored: {})", when_unscored.label(),)
                .map_err(map_io_error)?;
        }
    }
    if let Some(description) = rule.description() {
        writeln!(
            output,
            "  description: {}",
            escape_terminal_text(description),
        )
        .map_err(map_io_error)?;
    }
    if let Some(help_uri) = rule.help_uri() {
        writeln!(output, "  help: {}", escape_terminal_text(help_uri)).map_err(map_io_error)?;
    }
    write_text_items(output, "  tag", rule.tags().iter().map(String::as_str))
}

fn write_endpoint_dependency<W: Write>(
    output: &mut BoundedWriter<W>,
    endpoint: &ResolvedEndpointDependency,
) -> Result<(), PolicyRenderError> {
    write!(output, "  endpoint dependency: ").map_err(map_io_error)?;
    write_endpoint_identity(output, endpoint.identity())?;
    writeln!(output).map_err(map_io_error)?;
    write!(output, "    definition schema: ").map_err(map_io_error)?;
    write_endpoint_definition_schema(output, endpoint.definition_schema())?;
    writeln!(output).map_err(map_io_error)?;
    match endpoint.selector_schemas() {
        ResolvedEndpointSelectorSchemas::Query(resolution) => {
            write!(
                output,
                "    selector {}: ",
                escape_terminal_text(endpoint.selector_path().as_str()),
            )
            .map_err(map_io_error)?;
            write_schema_resolution_value(output, *resolution)?;
            writeln!(output).map_err(map_io_error)?;
        }
    }
    writeln!(output, "    semantic hash: {}", endpoint.semantic_hash()).map_err(map_io_error)?;
    writeln!(
        output,
        "    analysis projection hash: {}",
        endpoint.analysis_projection_hash(),
    )
    .map_err(map_io_error)?;
    let model = endpoint.model();
    writeln!(
        output,
        "    model: {} - {}",
        model.role.label(),
        escape_terminal_text(&model.display_name),
    )
    .map_err(map_io_error)?;
    write_text_items(
        output,
        "      category",
        model.categories.iter().map(|value| value.as_str()),
    )?;
    write!(output, "      binding: ").map_err(map_io_error)?;
    write_endpoint_binding(output, &model.binding)?;
    writeln!(output).map_err(map_io_error)?;
    if let Some(taint) = &model.taint {
        write_endpoint_taint(output, taint)?;
    }
    for superseded in &model.supersedes {
        write!(output, "      supersedes: ").map_err(map_io_error)?;
        write_endpoint_identity(output, superseded)?;
        writeln!(output).map_err(map_io_error)?;
    }
    for origin in endpoint.origins() {
        write_endpoint_origin(output, origin)?;
    }
    Ok(())
}

fn write_endpoint_definition_schema<W: Write>(
    output: &mut BoundedWriter<W>,
    schema: &EndpointDefinitionSchemaResolution,
) -> Result<(), PolicyRenderError> {
    match schema {
        EndpointDefinitionSchemaResolution::PolicyDocument { resolution } => {
            write!(output, "policy document ").map_err(map_io_error)?;
            write_schema_resolution_value(output, *resolution)
        }
        EndpointDefinitionSchemaResolution::CatalogDocument { schema_version } => {
            write!(output, "catalog document {schema_version}").map_err(map_io_error)
        }
    }
}

fn write_endpoint_binding<W: Write>(
    output: &mut BoundedWriter<W>,
    binding: &PolicyEndpointBinding,
) -> Result<(), PolicyRenderError> {
    match binding {
        PolicyEndpointBinding::MatchedValue => write!(output, "matched value"),
        PolicyEndpointBinding::Receiver => write!(output, "receiver"),
        PolicyEndpointBinding::ReturnValue { path: None } => write!(output, "return value"),
        PolicyEndpointBinding::ReturnValue { path: Some(path) } => {
            write!(output, "return value component {path:?}")
        }
        PolicyEndpointBinding::ResultIndex { index } => write!(output, "result {index}"),
        PolicyEndpointBinding::ArgumentIndex { index } => write!(output, "argument {index}"),
        PolicyEndpointBinding::ArgumentName { name } => {
            write!(output, "argument {}", escape_terminal_text(name))
        }
        PolicyEndpointBinding::FieldOf { base, name } => {
            write!(output, "field {} of ", escape_terminal_text(name)).map_err(map_io_error)?;
            return write_endpoint_binding(output, base);
        }
    }
    .map_err(map_io_error)
}

fn write_endpoint_taint<W: Write>(
    output: &mut BoundedWriter<W>,
    taint: &EndpointTaintSemantics,
) -> Result<(), PolicyRenderError> {
    match taint {
        EndpointTaintSemantics::Source {
            labels, evidence, ..
        } => {
            writeln!(output, "      taint: source").map_err(map_io_error)?;
            write_text_items(
                output,
                "        label",
                labels.iter().map(|value| value.as_str()),
            )?;
            if let Some(evidence) = evidence {
                write_taint_source_evidence(output, "        evidence", evidence)?;
            }
        }
        EndpointTaintSemantics::Sink {
            accepts,
            tags,
            impacts,
        } => {
            writeln!(output, "      taint: sink").map_err(map_io_error)?;
            write_text_items(
                output,
                "        accepts",
                accepts.iter().map(|value| value.as_str()),
            )?;
            write_text_items(
                output,
                "        tag",
                tags.iter().map(|value| value.as_str()),
            )?;
            write_text_items(
                output,
                "        impact",
                impacts.iter().map(|value| value.as_str()),
            )?;
        }
    }
    Ok(())
}

fn write_taint_source_evidence<W: Write>(
    output: &mut BoundedWriter<W>,
    label: &str,
    evidence: &TaintSourceEvidence,
) -> Result<(), PolicyRenderError> {
    write!(output, "{label}:").map_err(map_io_error)?;
    if let Some(boundary) = evidence.trust_boundary {
        write!(output, " trust boundary {}", boundary.label()).map_err(map_io_error)?;
    }
    if let Some(entry) = evidence.system_entry {
        write!(output, " system entry {}", entry.label()).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)
}

fn write_endpoint_origin<W: Write>(
    output: &mut BoundedWriter<W>,
    origin: &EndpointOrigin,
) -> Result<(), PolicyRenderError> {
    write!(output, "      origin: ").map_err(map_io_error)?;
    match origin {
        EndpointOrigin::PolicyLocal { path } => write!(
            output,
            "policy local {}",
            escape_terminal_text(path.as_str()),
        )
        .map_err(map_io_error)?,
        EndpointOrigin::Catalog { catalog } => write!(
            output,
            "catalog {}@{} ({})",
            escape_terminal_text(catalog.name.as_str()),
            catalog.version,
            catalog.semantic_hash,
        )
        .map_err(map_io_error)?,
        EndpointOrigin::ExactMatch { path, source } => write!(
            output,
            "exact match {} from {}",
            escape_terminal_text(path.as_str()),
            escape_terminal_text(source.as_str()),
        )
        .map_err(map_io_error)?,
        EndpointOrigin::MatchDirectory { path, source } => write!(
            output,
            "match directory {} from {}",
            escape_terminal_text(path.as_str()),
            escape_terminal_text(source.as_str()),
        )
        .map_err(map_io_error)?,
        EndpointOrigin::EndpointSetFile { path, source } => write!(
            output,
            "endpoint-set file {} from {}",
            escape_terminal_text(path.as_str()),
            escape_terminal_text(source.as_str()),
        )
        .map_err(map_io_error)?,
    }
    writeln!(output).map_err(map_io_error)
}

fn write_match_directory_manifest<W: Write>(
    output: &mut BoundedWriter<W>,
    manifest: &ResolvedMatchDirectoryManifest,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "  match directory {}: {} ({}, role {}, hash {})",
        escape_terminal_text(manifest.path().as_str()),
        escape_terminal_text(manifest.directory().as_str()),
        manifest.scope().label(),
        manifest.role().map_or("any", EndpointRole::label),
        manifest.semantic_hash(),
    )
    .map_err(map_io_error)?;
    write_category_predicate(output, "    categories", manifest.categories())?;
    for selected in manifest.selected() {
        write_manifest_entry(output, selected)?;
    }
    Ok(())
}

fn write_endpoint_set_dependency<W: Write>(
    output: &mut BoundedWriter<W>,
    dependency: &ResolvedEndpointSetDependency,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "  endpoint-set dependency {} (hash {})",
        escape_terminal_text(dependency.source().as_str()),
        dependency.semantic_hash(),
    )
    .map_err(map_io_error)?;
    for entry in dependency.entries() {
        writeln!(
            output,
            "    entry: {}",
            escape_terminal_text(entry.as_str()),
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn write_manifest_entry<W: Write>(
    output: &mut BoundedWriter<W>,
    entry: &ResolvedEndpointManifestEntry,
) -> Result<(), PolicyRenderError> {
    write!(output, "    selected endpoint: ").map_err(map_io_error)?;
    write_endpoint_identity(output, &entry.identity)?;
    writeln!(output).map_err(map_io_error)?;
    write!(output, "      definition schema: ").map_err(map_io_error)?;
    write_endpoint_definition_schema(output, &entry.definition_schema)?;
    writeln!(output).map_err(map_io_error)?;
    match &entry.selector_schemas {
        ResolvedEndpointSelectorSchemas::Query(resolution) => {
            write!(output, "      selector schema: ").map_err(map_io_error)?;
            write_schema_resolution_value(output, *resolution)?;
            writeln!(output).map_err(map_io_error)?;
        }
    }
    writeln!(output, "      semantic hash: {}", entry.semantic_hash).map_err(map_io_error)?;
    writeln!(
        output,
        "      analysis projection hash: {}",
        entry.analysis_projection_hash,
    )
    .map_err(map_io_error)
}

fn write_precedence_edge<W: Write>(
    output: &mut BoundedWriter<W>,
    edge: &ResolvedPrecedenceEdge,
) -> Result<(), PolicyRenderError> {
    write!(output, "  precedence: ").map_err(map_io_error)?;
    match edge {
        ResolvedPrecedenceEdge::Endpoint {
            dominant,
            dominated,
        } => {
            write!(output, "endpoint ").map_err(map_io_error)?;
            write_endpoint_identity(output, dominant)?;
            write!(output, " > ").map_err(map_io_error)?;
            write_endpoint_identity(output, dominated)?;
        }
        ResolvedPrecedenceEdge::FindingCombination {
            dominant,
            dominated,
        } => write!(
            output,
            "finding combination {} > {}",
            escape_terminal_text(dominant.as_str()),
            escape_terminal_text(dominated.as_str()),
        )
        .map_err(map_io_error)?,
        ResolvedPrecedenceEdge::TypestateEvent {
            dominant,
            dominated,
        } => write!(
            output,
            "typestate event {} > {}",
            escape_terminal_text(dominant.as_str()),
            escape_terminal_text(dominated.as_str()),
        )
        .map_err(map_io_error)?,
        ResolvedPrecedenceEdge::TypestateExpectation {
            dominant,
            dominated,
        } => write!(
            output,
            "typestate expectation {} > {}",
            escape_terminal_text(dominant.as_str()),
            escape_terminal_text(dominated.as_str()),
        )
        .map_err(map_io_error)?,
    }
    writeln!(output).map_err(map_io_error)
}

fn write_category_predicate<W: Write>(
    output: &mut BoundedWriter<W>,
    label: &str,
    predicate: &CategoryPredicate,
) -> Result<(), PolicyRenderError> {
    let (quantifier, categories) = match predicate {
        CategoryPredicate::Any { categories } => ("any", categories),
        CategoryPredicate::All { categories } => ("all", categories),
    };
    writeln!(output, "{label}: {quantifier}").map_err(map_io_error)?;
    write_text_items(
        output,
        "      category",
        categories.iter().map(|value| value.as_str()),
    )
}

fn write_schema_resolution<W: Write>(
    output: &mut BoundedWriter<W>,
    label: &str,
    resolution: SchemaVersionResolution,
) -> Result<(), PolicyRenderError> {
    write!(output, "{label}: ").map_err(map_io_error)?;
    write_schema_resolution_value(output, resolution)?;
    writeln!(output).map_err(map_io_error)
}

fn write_schema_resolution_value<W: Write>(
    output: &mut BoundedWriter<W>,
    resolution: SchemaVersionResolution,
) -> Result<(), PolicyRenderError> {
    write!(
        output,
        "{} ({})",
        resolution.version,
        schema_version_origin(resolution.origin),
    )
    .map_err(map_io_error)
}

fn named_cvss_component(
    components: &[CvssComponentResult],
    nomenclature: CvssNomenclature,
) -> Result<&CvssComponentResult, PolicyRenderError> {
    components
        .iter()
        .find(|component| component.nomenclature() == nomenclature)
        .ok_or(PolicyRenderError::InvalidCanonicalReport {
            detail: "a scored CVSS assessment is missing its named component",
        })
}

fn write_cvss_variant_detail<W: Write>(
    output: &mut BoundedWriter<W>,
    variant: &CvssAssessmentVariant,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "    vulnerability identity: {}",
        variant.vulnerability_identity(),
    )
    .map_err(map_io_error)?;
    write_text_items(
        output,
        "    source scenario",
        variant
            .source_scenarios()
            .iter()
            .map(|value| value.as_str()),
    )?;
    if variant.source_scenarios_truncated() {
        writeln!(
            output,
            "    source scenarios truncated: at least {} omitted",
            variant.omitted_source_scenarios_lower_bound(),
        )
        .map_err(map_io_error)?;
    }
    writeln!(
        output,
        "    source scenario set: {}",
        variant.source_scenario_set_hash(),
    )
    .map_err(map_io_error)?;
    write_text_items(
        output,
        "    witness reference",
        variant.witness_refs().iter().map(|value| value.as_str()),
    )?;
    if variant.witness_refs_truncated() {
        writeln!(output, "    witness references: truncated").map_err(map_io_error)?;
    }

    match variant.assessment() {
        CvssAssessment::Scored {
            version,
            nomenclature,
            vector,
            components,
            metrics,
            provenance,
            ..
        } => {
            writeln!(
                output,
                "    scored assessment: CVSS {} {}",
                cvss_version(*version),
                cvss_nomenclature(*nomenclature),
            )
            .map_err(map_io_error)?;
            writeln!(output, "      vector: {}", escape_terminal_text(vector),)
                .map_err(map_io_error)?;
            for component in components {
                writeln!(
                    output,
                    "      component {}: {:.1} {} {}",
                    cvss_nomenclature(component.nomenclature()),
                    component.score(),
                    cvss_severity(component.severity()),
                    escape_terminal_text(component.vector()),
                )
                .map_err(map_io_error)?;
            }
            for metric in metrics {
                write_cvss_metric_evidence(output, "      metric", metric)?;
            }
            write_cvss_provenance(output, provenance)?;
        }
        CvssAssessment::Unscored {
            version,
            established,
            missing_base_metrics,
            reasons,
            provenance,
            ..
        } => {
            writeln!(
                output,
                "    unscored assessment: CVSS {}",
                cvss_version(*version)
            )
            .map_err(map_io_error)?;
            for metric in established {
                write_cvss_metric_evidence(output, "      established metric", metric)?;
            }
            for metric in missing_base_metrics {
                writeln!(
                    output,
                    "      missing base metric: {}",
                    metric.first_label()
                )
                .map_err(map_io_error)?;
            }
            for reason in reasons {
                write_cvss_unscored_reason(output, reason)?;
            }
            write_cvss_provenance(output, provenance)?;
        }
    }
    Ok(())
}

fn write_cvss_metric_evidence<W: Write>(
    output: &mut BoundedWriter<W>,
    label: &str,
    evidence: &CvssMetricEvidence,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "{label}: {}={} ({}, {}; hash {})",
        evidence.metric().first_label(),
        evidence.value().first_label(),
        evidence.basis().label(),
        evidence.system_scope().label(),
        evidence.content_hash(),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "        rationale: {}",
        escape_terminal_text(evidence.rationale()),
    )
    .map_err(map_io_error)?;
    writeln!(
        output,
        "        assessor or tool: {}",
        escape_terminal_text(evidence.assessor_or_tool()),
    )
    .map_err(map_io_error)?;
    if let Some(assessed_at) = evidence.assessed_at() {
        writeln!(
            output,
            "        assessed at: {}",
            escape_terminal_text(assessed_at),
        )
        .map_err(map_io_error)?;
    }
    write_text_items(
        output,
        "        evidence",
        evidence.evidence_refs().iter().map(|value| value.as_str()),
    )?;
    write_text_items(
        output,
        "        assumption",
        evidence.assumptions().iter().map(String::as_str),
    )
}

fn write_cvss_unscored_reason<W: Write>(
    output: &mut BoundedWriter<W>,
    reason: &CvssUnscoredReason,
) -> Result<(), PolicyRenderError> {
    match reason {
        CvssUnscoredReason::MissingBaseEvidence => {
            writeln!(output, "      unscored reason: missing base evidence")
                .map_err(map_io_error)?;
        }
        CvssUnscoredReason::ConflictingMetricEvidence {
            metric,
            evidence_set_hash,
            evidence_refs,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
        } => {
            writeln!(
                output,
                "      unscored reason: conflicting {} evidence (set {})",
                metric.first_label(),
                evidence_set_hash,
            )
            .map_err(map_io_error)?;
            write_text_items(
                output,
                "        conflicting evidence",
                evidence_refs.iter().map(|value| value.as_str()),
            )?;
            if *evidence_refs_truncated {
                writeln!(
                    output,
                    "        conflicting evidence truncated: at least {} omitted",
                    omitted_evidence_refs_lower_bound,
                )
                .map_err(map_io_error)?;
            }
        }
        CvssUnscoredReason::IncoherentScenario {
            scenario_set_hash,
            scenario_ids,
            scenario_ids_truncated,
            omitted_scenario_ids_lower_bound,
            rationale,
        } => {
            writeln!(
                output,
                "      unscored reason: incoherent scenarios (set {}) - {}",
                scenario_set_hash,
                escape_terminal_text(rationale),
            )
            .map_err(map_io_error)?;
            write_text_items(
                output,
                "        incoherent scenario",
                scenario_ids.iter().map(|value| value.as_str()),
            )?;
            if *scenario_ids_truncated {
                writeln!(
                    output,
                    "        incoherent scenarios truncated: at least {} omitted",
                    omitted_scenario_ids_lower_bound,
                )
                .map_err(map_io_error)?;
            }
        }
        CvssUnscoredReason::RunIncomplete { reason } => {
            writeln!(
                output,
                "      unscored reason: run incomplete ({})",
                incomplete_reason(*reason),
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_cvss_provenance<W: Write>(
    output: &mut BoundedWriter<W>,
    provenance: &CvssAssessmentProvenance,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "      reducer: {}",
        escape_terminal_text(provenance.reducer()),
    )
    .map_err(map_io_error)?;
    write_text_items(
        output,
        "      provenance evidence",
        provenance
            .evidence_refs()
            .iter()
            .map(|value| value.as_str()),
    )?;
    for scope in provenance.overlay_scopes() {
        write!(output, "      overlay scope: ").map_err(map_io_error)?;
        write_overlay_scope(output, scope)?;
        writeln!(output).map_err(map_io_error)?;
    }
    for hash in provenance.content_hashes() {
        writeln!(output, "      evidence content hash: {hash}").map_err(map_io_error)?;
    }
    Ok(())
}

fn write_overlay_scope<W: Write>(
    output: &mut BoundedWriter<W>,
    scope: &PolicyOverlayScope,
) -> Result<(), PolicyRenderError> {
    match scope {
        PolicyOverlayScope::AllFindings => write!(output, "all findings"),
        PolicyOverlayScope::Policy { policy_id } => write!(
            output,
            "policy {}",
            escape_terminal_text(policy_id.as_str()),
        ),
        PolicyOverlayScope::Finding { finding_id } => write!(output, "finding {finding_id}"),
        PolicyOverlayScope::SourceScenario { scenario_id } => write!(
            output,
            "source scenario {}",
            escape_terminal_text(scenario_id.as_str()),
        ),
        PolicyOverlayScope::FindingScenario { finding, scenario } => write!(
            output,
            "finding {finding}, source scenario {}",
            escape_terminal_text(scenario.as_str()),
        ),
    }
    .map_err(map_io_error)
}

fn write_evidence_summary<W: Write>(
    output: &mut BoundedWriter<W>,
    finding: &PolicyFinding,
) -> Result<(), PolicyRenderError> {
    match finding.evidence() {
        PolicyFindingEvidence::Match { evidence } => {
            write!(
                output,
                "  evidence: {}",
                match_result_domain(evidence.result_domain())
            )
            .map_err(map_io_error)?;
            write_query_result_detail(output, evidence.terminal())?;
            if evidence.provenance_truncated() {
                write!(output, " (provenance truncated)").map_err(map_io_error)?;
            }
            writeln!(output).map_err(map_io_error)?;
        }
        PolicyFindingEvidence::Taint { evidence } => {
            write!(
                output,
                "  evidence: taint {} [source ",
                escape_terminal_text(evidence.source_display_name()),
            )
            .map_err(map_io_error)?;
            write_endpoint_identity(output, evidence.source_endpoint())?;
            write!(
                output,
                "] -> {} [sink ",
                escape_terminal_text(evidence.sink_display_name()),
            )
            .map_err(map_io_error)?;
            write_endpoint_identity(output, evidence.sink_endpoint())?;
            write!(output, "]; combination ").map_err(map_io_error)?;
            if let Some(combination) = evidence.selected_combination() {
                write!(output, "{}", escape_terminal_text(combination.as_str()),)
                    .map_err(map_io_error)?;
            } else {
                write!(output, "generated-default").map_err(map_io_error)?;
            }
            write!(
                output,
                "; {} source scenario{}{}",
                evidence.source_scenarios().len(),
                plural_suffix(evidence.source_scenarios().len()),
                if evidence.source_scenarios_truncated() {
                    ", truncated"
                } else {
                    ""
                },
            )
            .map_err(map_io_error)?;
            writeln!(output).map_err(map_io_error)?;
        }
        PolicyFindingEvidence::Flow { evidence } => {
            write!(
                output,
                "  evidence: flow {} [origin ",
                escape_terminal_text(evidence.origin_display_name()),
            )
            .map_err(map_io_error)?;
            write_endpoint_identity(output, evidence.origin_endpoint())?;
            write!(
                output,
                "] -> {} [observation ",
                escape_terminal_text(evidence.observation_display_name()),
            )
            .map_err(map_io_error)?;
            write_endpoint_identity(output, evidence.observation_endpoint())?;
            writeln!(output, "]").map_err(map_io_error)?;
        }
        PolicyFindingEvidence::Typestate { evidence } => {
            write!(
                output,
                "  evidence: typestate subject {}; source ",
                escape_terminal_text(evidence.subject().as_str()),
            )
            .map_err(map_io_error)?;
            write_endpoint_identity(output, evidence.source_endpoint())?;
            writeln!(
                output,
                "; violation {}; {} scenario{}{}",
                match evidence.violation() {
                    super::super::TypestateViolationEvidence::ErrorTransition { .. } => {
                        "error-transition"
                    }
                    super::super::TypestateViolationEvidence::TerminalExpectation { .. } => {
                        "terminal-expectation"
                    }
                },
                evidence.scenario_ids().len(),
                plural_suffix(evidence.scenario_ids().len()),
                if evidence.scenarios_truncated() {
                    ", truncated"
                } else {
                    ""
                },
            )
            .map_err(map_io_error)?;
        }
        PolicyFindingEvidence::Assertion { evidence } => {
            let observed = evidence
                .observed()
                .map_or_else(|| evidence.actual_count().to_string(), str::to_string);
            writeln!(
                output,
                "  evidence: {} assertion {} at role {}; expected {} {}, found {}",
                escape_terminal_text(evidence.assert_kind()),
                escape_terminal_text(evidence.anchor().assert_id()),
                escape_terminal_text(evidence.asserted_role()),
                escape_terminal_text(evidence.expected_class()),
                escape_terminal_text(evidence.expectation()),
                escape_terminal_text(&observed),
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_evidence_detail<W: Write>(
    output: &mut BoundedWriter<W>,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyRenderError> {
    match evidence {
        PolicyFindingEvidence::Assertion { evidence } => {
            writeln!(
                output,
                "  assertion anchor: strong; subject ast {} in {}",
                escape_terminal_text(evidence.anchor().subject_ast_id()),
                escape_terminal_text(evidence.anchor().path().as_str()),
            )
            .map_err(map_io_error)?;
            for capability in evidence.capability() {
                write!(output, "  capability: ").map_err(map_io_error)?;
                write_capability(output, capability)?;
                writeln!(output).map_err(map_io_error)?;
            }
        }
        PolicyFindingEvidence::Match { evidence } => {
            write_match_anchor(output, evidence.anchor())?;
            write_query_result_line(output, "  match terminal", evidence.terminal())?;
            for provenance in evidence.provenance() {
                write_query_provenance(output, provenance)?;
            }
            if evidence.provenance_truncated() {
                writeln!(output, "  query provenance: truncated").map_err(map_io_error)?;
            }
        }
        PolicyFindingEvidence::Taint { evidence } => {
            if let Some(anchor) = evidence.anchor().strong_fields() {
                write!(output, "  taint anchor: strong; sink identity ").map_err(map_io_error)?;
                write_optional_stable_identity(output, Some(anchor.sink_identity()))?;
                writeln!(output).map_err(map_io_error)?;
                writeln!(
                    output,
                    "    source endpoint projection: {}",
                    anchor.source_endpoint_analysis_projection_hash(),
                )
                .map_err(map_io_error)?;
                writeln!(
                    output,
                    "    sink endpoint projection: {}",
                    anchor.sink_endpoint_analysis_projection_hash(),
                )
                .map_err(map_io_error)?;
                writeln!(
                    output,
                    "    source scenario set: {}",
                    anchor.source_scenario_set_hash(),
                )
                .map_err(map_io_error)?;
            } else if let Some(anchor) = evidence.anchor().weak_fields() {
                writeln!(
                    output,
                    "  taint anchor: weak; typed key {}",
                    escape_terminal_text(anchor.typed_key().as_str()),
                )
                .map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  analysis finding: {}",
                escape_terminal_text(evidence.analysis_finding_id().as_str()),
            )
            .map_err(map_io_error)?;
            writeln!(
                output,
                "  sink event: {}",
                escape_terminal_text(evidence.sink().as_str()),
            )
            .map_err(map_io_error)?;
            write_text_items(
                output,
                "  source category",
                evidence
                    .source_categories()
                    .iter()
                    .map(|value| value.as_str()),
            )?;
            write_text_items(
                output,
                "  sink category",
                evidence
                    .sink_categories()
                    .iter()
                    .map(|value| value.as_str()),
            )?;
            write_text_items(
                output,
                "  sink tag",
                evidence.sink_tags().iter().map(|value| value.as_str()),
            )?;
            write_text_items(
                output,
                "  sink impact",
                evidence.sink_impacts().iter().map(|value| value.as_str()),
            )?;
            write_text_items(
                output,
                "  reached source label",
                evidence
                    .reached_source_labels()
                    .iter()
                    .map(|value| value.as_str()),
            )?;
            for origin in evidence.origins() {
                write!(
                    output,
                    "  taint origin {}: {} from ",
                    escape_terminal_text(origin.scenario_id().as_str()),
                    escape_terminal_text(origin.source_label().as_str()),
                )
                .map_err(map_io_error)?;
                write_endpoint_identity(output, origin.source_endpoint())?;
                write!(output, " at ").map_err(map_io_error)?;
                write_location(output, origin.primary()).map_err(map_io_error)?;
                write!(output, " ({})", origin.certainty().label()).map_err(map_io_error)?;
                write_evidence_refs_suffix(output, origin.evidence_refs())?;
                writeln!(output).map_err(map_io_error)?;
                if let Some(source_evidence) = origin.source_evidence() {
                    write_taint_source_evidence(output, "    source evidence", source_evidence)?;
                }
            }
            if evidence.origins_truncated() {
                writeln!(output, "  taint origins: truncated").map_err(map_io_error)?;
            }
            write_text_items(
                output,
                "  source scenario",
                evidence
                    .source_scenarios()
                    .iter()
                    .map(|value| value.as_str()),
            )?;
            if evidence.source_scenarios_truncated() {
                writeln!(
                    output,
                    "  source scenarios truncated: at least {} omitted",
                    evidence.omitted_source_scenarios_lower_bound(),
                )
                .map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  source scenario set: {}",
                evidence.source_scenario_set_hash(),
            )
            .map_err(map_io_error)?;
            write_text_items(
                output,
                "  taint witness reference",
                evidence.witness_refs().iter().map(|value| value.as_str()),
            )?;
            if evidence.witness_refs_truncated() {
                writeln!(output, "  taint witness references: truncated").map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  taint projection: {}",
                evidence.projection_facts_hash(),
            )
            .map_err(map_io_error)?;
        }
        PolicyFindingEvidence::Flow { evidence } => {
            if let Some(anchor) = evidence.anchor().strong_fields() {
                write!(output, "  flow anchor: strong; observation identity ")
                    .map_err(map_io_error)?;
                write_optional_stable_identity(output, Some(anchor.sink_identity()))?;
                writeln!(output).map_err(map_io_error)?;
                writeln!(
                    output,
                    "    origin endpoint projection: {}",
                    anchor.source_endpoint_analysis_projection_hash(),
                )
                .map_err(map_io_error)?;
                writeln!(
                    output,
                    "    observation endpoint projection: {}",
                    anchor.sink_endpoint_analysis_projection_hash(),
                )
                .map_err(map_io_error)?;
            } else if let Some(anchor) = evidence.anchor().weak_fields() {
                writeln!(
                    output,
                    "  flow anchor: weak; typed key {}",
                    escape_terminal_text(anchor.typed_key().as_str()),
                )
                .map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  analysis finding: {}",
                escape_terminal_text(evidence.analysis_finding_id().as_str()),
            )
            .map_err(map_io_error)?;
            writeln!(
                output,
                "  observation event: {}",
                escape_terminal_text(evidence.observation().as_str()),
            )
            .map_err(map_io_error)?;
            for origin in evidence.origins() {
                write!(output, "  flow origin: from ").map_err(map_io_error)?;
                write_endpoint_identity(output, origin.source_endpoint())?;
                write!(output, " at ").map_err(map_io_error)?;
                write_location(output, origin.primary()).map_err(map_io_error)?;
                write!(output, " ({})", origin.certainty().label()).map_err(map_io_error)?;
                write_evidence_refs_suffix(output, origin.evidence_refs())?;
                writeln!(output).map_err(map_io_error)?;
            }
            if evidence.origins_truncated() {
                writeln!(output, "  flow origins: truncated").map_err(map_io_error)?;
            }
            write_text_items(
                output,
                "  flow witness reference",
                evidence.witness_refs().iter().map(|value| value.as_str()),
            )?;
            if evidence.witness_refs_truncated() {
                writeln!(output, "  flow witness references: truncated").map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  flow projection: {}",
                evidence.projection_facts_hash(),
            )
            .map_err(map_io_error)?;
        }
        PolicyFindingEvidence::Typestate { evidence } => {
            if let Some(anchor) = evidence.anchor().strong_fields() {
                writeln!(output, "  typestate anchor: strong").map_err(map_io_error)?;
                writeln!(output, "    protocol hash: {}", anchor.protocol_hash())
                    .map_err(map_io_error)?;
                write!(output, "    subject identity: ").map_err(map_io_error)?;
                write_optional_stable_identity(output, Some(anchor.subject_identity()))?;
                writeln!(output).map_err(map_io_error)?;
                write!(output, "    violation site identity: ").map_err(map_io_error)?;
                write_optional_stable_identity(output, Some(anchor.violation_site_identity()))?;
                writeln!(output).map_err(map_io_error)?;
                writeln!(output, "    scenario set: {}", anchor.scenario_set_hash())
                    .map_err(map_io_error)?;
                writeln!(output, "    violation hash: {}", anchor.violation_hash())
                    .map_err(map_io_error)?;
            } else if let Some(anchor) = evidence.anchor().weak_fields() {
                writeln!(
                    output,
                    "  typestate anchor: weak; typed key {}",
                    escape_terminal_text(anchor.typed_key().as_str()),
                )
                .map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  analysis finding: {}",
                escape_terminal_text(evidence.analysis_finding_id().as_str()),
            )
            .map_err(map_io_error)?;
            writeln!(output, "  typestate protocol: {}", evidence.protocol_hash())
                .map_err(map_io_error)?;
            writeln!(
                output,
                "  typestate binding plan: {}",
                evidence.binding_plan_hash(),
            )
            .map_err(map_io_error)?;
            if let Some(site) = evidence.violation_site() {
                write!(output, "  violation site: ").map_err(map_io_error)?;
                write_optional_stable_identity(output, Some(site))?;
                writeln!(output).map_err(map_io_error)?;
            } else {
                writeln!(output, "  violation site: unavailable").map_err(map_io_error)?;
            }
            write_typestate_violation(output, evidence.violation())?;
            write_text_items(
                output,
                "  typestate scenario",
                evidence.scenario_ids().iter().map(|value| value.as_str()),
            )?;
            if evidence.scenarios_truncated() {
                writeln!(
                    output,
                    "  typestate scenarios truncated: at least {} omitted",
                    evidence.omitted_scenarios_lower_bound(),
                )
                .map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  typestate scenario set: {}",
                evidence.scenario_set_hash()
            )
            .map_err(map_io_error)?;
            write_text_items(
                output,
                "  typestate witness reference",
                evidence.witness_refs().iter().map(|value| value.as_str()),
            )?;
            if evidence.witness_refs_truncated() {
                writeln!(output, "  typestate witness references: truncated")
                    .map_err(map_io_error)?;
            }
            writeln!(
                output,
                "  typestate projection: {}",
                evidence.projection_facts_hash(),
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_match_anchor<W: Write>(
    output: &mut BoundedWriter<W>,
    anchor: &MatchFindingAnchor,
) -> Result<(), PolicyRenderError> {
    match anchor {
        MatchFindingAnchor::Strong(anchor) => {
            writeln!(
                output,
                "  match anchor: strong {} {}",
                match_result_domain(anchor.result_domain()),
                escape_terminal_text(anchor.path().as_str()),
            )
            .map_err(map_io_error)?;
            write!(output, "    semantic owner: ").map_err(map_io_error)?;
            write_optional_stable_identity(output, anchor.semantic_owner())?;
            writeln!(output).map_err(map_io_error)?;
            if let Some(hash) = anchor.selected_source_sha256() {
                writeln!(output, "    selected source: {hash}").map_err(map_io_error)?;
            } else {
                writeln!(output, "    selected source: unavailable").map_err(map_io_error)?;
            }
            writeln!(
                output,
                "    occurrence ordinal: {}",
                anchor.occurrence_ordinal(),
            )
            .map_err(map_io_error)?;
        }
        MatchFindingAnchor::Weak(anchor) => {
            writeln!(
                output,
                "  match anchor: weak {} {}",
                match_result_domain(anchor.result_domain()),
                escape_terminal_text(anchor.path().as_str()),
            )
            .map_err(map_io_error)?;
            writeln!(
                output,
                "    typed key: {}",
                escape_terminal_text(anchor.typed_key().as_str()),
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_query_provenance<W: Write>(
    output: &mut BoundedWriter<W>,
    provenance: &PolicyQueryProvenance,
) -> Result<(), PolicyRenderError> {
    write!(output, "  query provenance branch:").map_err(map_io_error)?;
    if provenance.branch().is_empty() {
        write!(output, " root").map_err(map_io_error)?;
    } else {
        for index in provenance.branch() {
            write!(output, " {index}").map_err(map_io_error)?;
        }
    }
    writeln!(output).map_err(map_io_error)?;
    write_query_result_line(output, "    seed", provenance.seed())?;
    for step in provenance.steps() {
        write_query_result_line(output, "    result", step.result())?;
        writeln!(
            output,
            "      operation: {}",
            escape_terminal_text(step.operation()),
        )
        .map_err(map_io_error)?;
        if let Some(via) = step.via() {
            write_query_result_line(output, "      via", via)?;
        }
    }
    Ok(())
}

fn write_query_result_line<W: Write>(
    output: &mut BoundedWriter<W>,
    label: &str,
    result: &PolicyQueryResultRef,
) -> Result<(), PolicyRenderError> {
    write!(output, "{label}: {}", query_result_kind(result)).map_err(map_io_error)?;
    write_query_result_detail(output, result)?;
    if let PolicyQueryResultRef::StructuralMatch { identity, .. } = result {
        write!(output, "; identity ").map_err(map_io_error)?;
        write_optional_stable_identity(output, identity.as_ref())?;
    }
    if !matches!(result, PolicyQueryResultRef::File { .. })
        && let Some(location) = result.location()
    {
        write!(output, " at ").map_err(map_io_error)?;
        write_location(output, location).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)
}

fn write_typestate_violation<W: Write>(
    output: &mut BoundedWriter<W>,
    violation: &TypestateViolationEvidence,
) -> Result<(), PolicyRenderError> {
    match violation {
        TypestateViolationEvidence::ErrorTransition {
            event_id,
            endpoint,
            from,
            to,
        } => {
            write!(
                output,
                "  error transition {}: {} -> {}",
                escape_terminal_text(event_id.as_str()),
                escape_terminal_text(from.as_str()),
                escape_terminal_text(to.as_str()),
            )
            .map_err(map_io_error)?;
            if let Some(endpoint) = endpoint {
                write!(output, "; endpoint ").map_err(map_io_error)?;
                write_endpoint_identity(output, endpoint)?;
            }
            writeln!(output).map_err(map_io_error)?;
        }
        TypestateViolationEvidence::TerminalExpectation {
            expectation_id,
            terminal,
            observed_state,
            expected_states,
        } => {
            write!(
                output,
                "  terminal expectation {}: observed {} at ",
                escape_terminal_text(expectation_id.as_str()),
                escape_terminal_text(observed_state.as_str()),
            )
            .map_err(map_io_error)?;
            write_typestate_terminal(output, terminal)?;
            writeln!(output).map_err(map_io_error)?;
            write_text_items(
                output,
                "    expected state",
                expected_states.iter().map(|value| value.as_str()),
            )?;
        }
    }
    Ok(())
}

fn write_typestate_terminal<W: Write>(
    output: &mut BoundedWriter<W>,
    terminal: &ResolvedTypestateTerminal,
) -> Result<(), PolicyRenderError> {
    match terminal {
        ResolvedTypestateTerminal::Endpoint { endpoint, phase } => {
            write!(output, "endpoint ").map_err(map_io_error)?;
            write_endpoint_identity(output, endpoint)?;
            write!(output, " ({})", endpoint_phase(*phase)).map_err(map_io_error)
        }
        ResolvedTypestateTerminal::SemanticEvent { event } => write!(
            output,
            "semantic event {}/{}",
            event.label(),
            event.scope().label()
        )
        .map_err(map_io_error),
    }
}

fn write_certainty_detail<W: Write>(
    output: &mut BoundedWriter<W>,
    certainty: &FindingCertainty,
) -> Result<(), PolicyRenderError> {
    for reason in certainty.reasons() {
        write!(output, "  certainty reason: ").map_err(map_io_error)?;
        match reason {
            CertaintyReason::AnalyzerAmbiguity { code } => {
                write!(output, "analyzer ambiguity {}", escape_terminal_text(code),)
                    .map_err(map_io_error)?
            }
            CertaintyReason::PolicyDeclared { reason } => {
                write!(
                    output,
                    "policy declared possible: {}",
                    escape_terminal_text(reason)
                )
                .map_err(map_io_error)?;
            }
            CertaintyReason::MayEvidence { reason } => {
                write!(output, "may evidence {}", escape_terminal_text(reason))
                    .map_err(map_io_error)?;
            }
            _ => write!(output, "{}", reason.label()).map_err(map_io_error)?,
        }
        writeln!(output).map_err(map_io_error)?;
    }
    Ok(())
}

fn write_proof_detail<W: Write>(
    output: &mut BoundedWriter<W>,
    proof: &ProofMetadata,
) -> Result<(), PolicyRenderError> {
    for reason in proof.reasons() {
        write!(output, "  proof reason: ").map_err(map_io_error)?;
        match reason {
            ProofReason::AnalyzerEvidence { code } => {
                write!(output, "analyzer evidence {}", escape_terminal_text(code))
                    .map_err(map_io_error)?;
            }
            ProofReason::AuthoredArmClosure {
                model,
                content,
                contract_version,
            } => write!(
                output,
                "authored arm closure model {} content {} contract {}",
                escape_terminal_text(model),
                escape_terminal_text(content),
                contract_version,
            )
            .map_err(map_io_error)?,
            _ => write!(output, "{}", reason.label()).map_err(map_io_error)?,
        }
        writeln!(output).map_err(map_io_error)?;
    }
    write_text_items(
        output,
        "  proof evidence",
        proof.evidence_refs().iter().map(|value| value.as_str()),
    )
}

fn write_organizational_risk<W: Write>(
    output: &mut BoundedWriter<W>,
    risk: &OrganizationalRiskAssessment,
) -> Result<(), PolicyRenderError> {
    writeln!(
        output,
        "  organizational risk: {} {} - {}",
        escape_terminal_text(risk.scheme()),
        escape_terminal_text(risk.rating()),
        escape_terminal_text(risk.rationale()),
    )
    .map_err(map_io_error)?;
    if let Some(assessor) = risk.assessor() {
        writeln!(output, "    assessor: {}", escape_terminal_text(assessor),)
            .map_err(map_io_error)?;
    }
    write_text_items(
        output,
        "    risk evidence",
        risk.evidence_refs().iter().map(|value| value.as_str()),
    )?;
    writeln!(output, "    assessment hash: {}", risk.content_hash()).map_err(map_io_error)
}

fn write_evidence_refs_suffix<W: Write>(
    output: &mut BoundedWriter<W>,
    evidence_refs: &[EvidenceRef],
) -> Result<(), PolicyRenderError> {
    if evidence_refs.is_empty() {
        return Ok(());
    }
    write!(output, " [evidence").map_err(map_io_error)?;
    for evidence in evidence_refs {
        write!(output, " {}", escape_terminal_text(evidence.as_str())).map_err(map_io_error)?;
    }
    write!(output, "]").map_err(map_io_error)
}

fn write_text_items<'a, W, I>(
    output: &mut BoundedWriter<W>,
    label: &str,
    values: I,
) -> Result<(), PolicyRenderError>
where
    W: Write,
    I: IntoIterator<Item = &'a str>,
{
    for value in values {
        writeln!(output, "{label}: {}", escape_terminal_text(value)).map_err(map_io_error)?;
    }
    Ok(())
}

fn write_query_result_detail<W: Write>(
    output: &mut BoundedWriter<W>,
    result: &PolicyQueryResultRef,
) -> Result<(), PolicyRenderError> {
    match result {
        PolicyQueryResultRef::Directive { .. } => {}
        PolicyQueryResultRef::Procedure { source_owner } => {
            write_optional_stable_identity(output, Some(source_owner))?;
        }
        PolicyQueryResultRef::DependencyEvidence {
            package,
            exact_version,
            source,
            id,
            ..
        } => {
            write!(
                output,
                " dependency {} version {} source {} identity {}",
                escape_terminal_text(package),
                escape_terminal_text(exact_version.as_deref().unwrap_or("unresolved")),
                escape_terminal_text(source.as_deref().unwrap_or("unspecified")),
                escape_terminal_text(id)
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::ConfigurationFact { id, fact_id, .. } => {
            write!(
                output,
                " fact {} identity {}",
                escape_terminal_text(id),
                escape_terminal_text(fact_id),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::GenerationSite {
            id, ast_id, kind, ..
        } => {
            write!(
                output,
                " {} identity {}; ast_id {}",
                escape_terminal_text(kind),
                escape_terminal_text(id),
                escape_terminal_text(ast_id.as_deref().unwrap_or("unspecified")),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::Export {
            id,
            form,
            exported_name,
            target_fq_name,
            local_definition,
            ..
        } => {
            write!(
                output,
                " export {} name {} target {} identity {}",
                escape_terminal_text(form),
                escape_terminal_text(exported_name),
                escape_terminal_text(target_fq_name.as_deref().unwrap_or("unresolved")),
                escape_terminal_text(id),
            )
            .map_err(map_io_error)?;
            match local_definition {
                Some(super::super::finding::PolicyExportLocalDefinition::Defined {
                    binding_name,
                    binding_kind,
                    binding_location,
                }) => {
                    let region = binding_location
                        .region()
                        .expect("validated export binding location has a source region");
                    write!(
                        output,
                        " local definition {} {} at {}:{}:{}",
                        escape_terminal_text(binding_kind),
                        escape_terminal_text(binding_name),
                        escape_terminal_text(binding_location.path()),
                        region.start_line(),
                        region.start_column(),
                    )
                    .map_err(map_io_error)?;
                }
                Some(super::super::finding::PolicyExportLocalDefinition::Undefined) => {
                    write!(output, " local definition undefined").map_err(map_io_error)?;
                }
                Some(super::super::finding::PolicyExportLocalDefinition::Unknown) => {
                    write!(output, " local definition unknown").map_err(map_io_error)?;
                }
                None => {}
            }
        }
        PolicyQueryResultRef::CrossDomain {
            operator,
            domain,
            configuration_location,
            ..
        } => {
            write!(
                output,
                " {} {}",
                escape_terminal_text(operator),
                escape_terminal_text(domain),
            )
            .map_err(map_io_error)?;
            if let Some(location) = configuration_location {
                write!(
                    output,
                    " configuration {}",
                    escape_terminal_text(location.path())
                )
                .map_err(map_io_error)?;
            }
        }
        PolicyQueryResultRef::PythonHierarchyFact {
            fact_kind,
            ancestry_basis,
            ..
        } => {
            write!(
                output,
                " Python {} ({} retained runtime claims)",
                escape_terminal_text(fact_kind),
                ancestry_basis.claims.len()
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::StructuralMatch { kind, .. } => {
            write!(output, " {}", escape_terminal_text(kind)).map_err(map_io_error)?;
        }
        PolicyQueryResultRef::Binding { id, name, .. } => {
            write!(
                output,
                " binding {} identity {}",
                escape_terminal_text(name),
                escape_terminal_text(id),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::LexicalScope { id, index, .. } => {
            write!(
                output,
                " lexical scope {} identity {}",
                index,
                escape_terminal_text(id),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::Occurrence {
            id, class, role, ..
        } => {
            write!(
                output,
                " occurrence {} {} identity {}",
                escape_terminal_text(class),
                escape_terminal_text(role),
                escape_terminal_text(id),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::Declaration {
            kind,
            fq_name,
            identity,
            ..
        } => {
            write!(
                output,
                " {} {}; identity ",
                escape_terminal_text(kind),
                escape_terminal_text(fq_name),
            )
            .map_err(map_io_error)?;
            write_optional_stable_identity(output, identity.as_ref())?;
        }
        PolicyQueryResultRef::File { path } => {
            write!(output, " {}", escape_terminal_text(path.as_str())).map_err(map_io_error)?;
        }
        PolicyQueryResultRef::ReferenceSite {
            target_fq_name,
            target_identity,
            usage_kind,
            reference_facets,
            proof,
            ..
        } => {
            write!(
                output,
                " target {}; target identity ",
                escape_terminal_text(target_fq_name),
            )
            .map_err(map_io_error)?;
            write_optional_stable_identity(output, target_identity.as_ref())?;
            write!(output, "; usage ").map_err(map_io_error)?;
            if let Some(kind) = usage_kind {
                write!(output, "{}", escape_terminal_text(kind)).map_err(map_io_error)?;
            } else {
                write!(output, "unspecified").map_err(map_io_error)?;
            }
            write!(
                output,
                "; facets known={:?}, undecided={:?}; proof {}",
                reference_facets.known,
                reference_facets.undecided,
                query_proof(*proof)
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::ReferenceEdge {
            id,
            target_fq_name,
            reference_facets,
            proof,
            ..
        } => {
            write!(
                output,
                " edge {}; target {}; facets known={:?}, undecided={:?}; proof {}",
                escape_terminal_text(id),
                escape_terminal_text(target_fq_name),
                reference_facets.known,
                reference_facets.undecided,
                query_proof(*proof)
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::CallSite {
            caller_fq_name,
            caller_identity,
            callee_fq_name,
            callee_identity,
            proof,
            ..
        } => {
            write!(
                output,
                " call {} [identity ",
                escape_terminal_text(caller_fq_name),
            )
            .map_err(map_io_error)?;
            write_optional_stable_identity(output, caller_identity.as_ref())?;
            write!(
                output,
                "] -> {} [identity ",
                escape_terminal_text(callee_fq_name),
            )
            .map_err(map_io_error)?;
            write_optional_stable_identity(output, callee_identity.as_ref())?;
            write!(output, "]; proof {}", query_proof(*proof)).map_err(map_io_error)?;
        }
        PolicyQueryResultRef::ExpressionSite {
            input_kind,
            parameter_index,
            parameter_name,
            ..
        } => {
            write!(output, " {}", escape_terminal_text(input_kind)).map_err(map_io_error)?;
            if let Some(index) = parameter_index {
                write!(output, "; parameter index {index}").map_err(map_io_error)?;
            }
            if let Some(name) = parameter_name {
                write!(output, "; parameter name {}", escape_terminal_text(name))
                    .map_err(map_io_error)?;
            }
        }
        PolicyQueryResultRef::JsxAttributeValue {
            element_identity,
            coverage,
            ast_id,
            ..
        } => {
            write!(
                output,
                " {}; coverage {}; ast_id {}",
                escape_terminal_text(element_identity),
                escape_terminal_text(coverage),
                escape_terminal_text(ast_id),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::MemberTargetAnalysis {
            outcome,
            coverage,
            capture,
            ..
        } => {
            write!(
                output,
                " outcome {}; coverage {}",
                escape_terminal_text(outcome),
                escape_terminal_text(coverage),
            )
            .map_err(map_io_error)?;
            if let Some(capture) = capture {
                write!(output, "; capture {}", escape_terminal_text(capture))
                    .map_err(map_io_error)?;
            }
        }
        PolicyQueryResultRef::FieldWriteValue {
            assignment_ast_id,
            rhs_ast_id,
            receiver_identity_id,
            member_target_id,
            proof,
            completeness,
            coverage,
            ..
        } => {
            write!(
                output,
                " assignment {}; rhs {}; receiver {}; member {}; proof {}; completeness {}; coverage {}",
                escape_terminal_text(assignment_ast_id),
                escape_terminal_text(rhs_ast_id),
                escape_terminal_text(receiver_identity_id),
                escape_terminal_text(member_target_id),
                escape_terminal_text(proof),
                escape_terminal_text(completeness),
                escape_terminal_text(coverage),
            )
            .map_err(map_io_error)?;
        }
        PolicyQueryResultRef::ReceiverAnalysis {
            analysis_kind,
            outcome,
            capture,
            ..
        } => {
            write!(
                output,
                " {}; outcome {}",
                escape_terminal_text(analysis_kind),
                escape_terminal_text(outcome),
            )
            .map_err(map_io_error)?;
            if let Some(capture) = capture {
                write!(output, "; capture {}", escape_terminal_text(capture))
                    .map_err(map_io_error)?;
            }
        }
        PolicyQueryResultRef::Unsupported {
            query_result_kind, ..
        } => {
            write!(output, " {}", escape_terminal_text(query_result_kind)).map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_endpoint_identity<W: Write>(
    output: &mut BoundedWriter<W>,
    identity: &ResolvedEndpointIdentity,
) -> Result<(), PolicyRenderError> {
    match identity {
        ResolvedEndpointIdentity::Local {
            policy_id,
            entry_id,
        } => write!(
            output,
            "local(policy={}, entry={})",
            escape_terminal_text(policy_id.as_str()),
            escape_terminal_text(entry_id.as_str()),
        ),
        ResolvedEndpointIdentity::Catalog { catalog, entry_id } => write!(
            output,
            "catalog(name={}, version={}, hash={}, entry={})",
            escape_terminal_text(catalog.name.as_str()),
            catalog.version,
            catalog.semantic_hash,
            escape_terminal_text(entry_id.as_str()),
        ),
        ResolvedEndpointIdentity::MatchEndpoint { endpoint_id } => write!(
            output,
            "match(endpoint={})",
            escape_terminal_text(endpoint_id.as_str()),
        ),
    }
    .map_err(map_io_error)
}

fn write_optional_stable_identity<W: Write>(
    output: &mut BoundedWriter<W>,
    identity: Option<&StableSemanticIdentity>,
) -> Result<(), PolicyRenderError> {
    let Some(identity) = identity else {
        return write!(output, "unavailable").map_err(map_io_error);
    };
    write!(
        output,
        "{}:{}:",
        escape_terminal_text(identity.namespace()),
        escape_terminal_text(identity.path().as_str()),
    )
    .map_err(map_io_error)?;
    if let Some(id) = identity.declaration_id() {
        write!(output, "{}", escape_terminal_text(id))
    } else {
        write!(
            output,
            "{}:{}",
            identity
                .derivation()
                .expect("a derived stable identity has a derivation")
                .as_str(),
            escape_terminal_text(
                identity
                    .semantic_key()
                    .expect("a derived stable identity has a semantic key")
            ),
        )
    }
    .map_err(map_io_error)
}

fn write_classification<W: Write>(
    output: &mut BoundedWriter<W>,
    classification: &FindingClassification,
) -> Result<(), PolicyRenderError> {
    let FindingClassification::Classified {
        broad, refinements, ..
    } = classification
    else {
        return writeln!(output, "  classification: unclassified").map_err(map_io_error);
    };
    write!(
        output,
        "  classification: {} {}",
        escape_terminal_text(broad.taxonomy()),
        escape_terminal_text(broad.identifier()),
    )
    .map_err(map_io_error)?;
    if let Some(name) = broad.name() {
        write!(output, " ({})", escape_terminal_text(name)).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)?;
    write_classification_provenance(output, "    provenance", broad.provenance())?;
    for refinement in refinements {
        write!(
            output,
            "    refinement: {} {}",
            escape_terminal_text(refinement.taxonomy()),
            escape_terminal_text(refinement.identifier()),
        )
        .map_err(map_io_error)?;
        if let Some(name) = refinement.name() {
            write!(output, " ({})", escape_terminal_text(name)).map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
        write_classification_provenance(output, "      provenance", refinement.provenance())?;
    }
    Ok(())
}

fn write_classification_provenance<W: Write>(
    output: &mut BoundedWriter<W>,
    label: &str,
    provenance: &ClassificationProvenance,
) -> Result<(), PolicyRenderError> {
    write!(output, "{label}: ").map_err(map_io_error)?;
    match provenance {
        ClassificationProvenance::PolicyFallback => {
            writeln!(output, "policy fallback").map_err(map_io_error)?;
        }
        ClassificationProvenance::PolicyRefinement { refinement_index } => {
            writeln!(output, "policy refinement {refinement_index}").map_err(map_io_error)?;
        }
        ClassificationProvenance::FindingCombination { combination_id } => {
            writeln!(
                output,
                "finding combination {}",
                escape_terminal_text(combination_id.as_str()),
            )
            .map_err(map_io_error)?;
        }
        ClassificationProvenance::AnalysisEvidence {
            adapter,
            evidence_refs,
        } => {
            writeln!(
                output,
                "analysis evidence {}",
                escape_terminal_text(adapter),
            )
            .map_err(map_io_error)?;
            write_text_items(
                output,
                "        evidence",
                evidence_refs.iter().map(|value| value.as_str()),
            )?;
        }
    }
    Ok(())
}

fn write_run_diagnostics<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
) -> Result<(), PolicyRenderError> {
    for diagnostic in run.diagnostics() {
        write!(
            output,
            "policy {} diagnostic: [{}; {}] ",
            escape_terminal_text(run.policy_id().as_str()),
            diagnostic_severity(diagnostic.severity()),
            diagnostic_impact(diagnostic.impact()),
        )
        .map_err(map_io_error)?;
        write_policy_diagnostic_code(output, diagnostic.code())?;
        write!(output, ": {}", escape_terminal_text(diagnostic.message())).map_err(map_io_error)?;
        write_related_location_omissions(
            output,
            "  ",
            diagnostic.omitted_related_locations_lower_bound(),
        )?;
        // A folded entry stands for every diagnostic of its reason family, so
        // the count is the only place that census survives the cap (#2356).
        if diagnostic.rendered_family_count() > 1 {
            write!(output, " [x{}]", diagnostic.rendered_family_count()).map_err(map_io_error)?;
        }
        if let Some(primary) = diagnostic.primary() {
            write!(output, " at ").map_err(map_io_error)?;
            write_location(output, primary).map_err(map_io_error)?;
        }
        writeln!(output).map_err(map_io_error)?;
        for related in diagnostic.related() {
            write!(
                output,
                "  diagnostic related {}: ",
                location_relationship(related.relationship()),
            )
            .map_err(map_io_error)?;
            write_location(output, related.location()).map_err(map_io_error)?;
            if let Some(label) = related.label() {
                write!(output, " [{}]", escape_terminal_text(label)).map_err(map_io_error)?;
            }
            write_evidence_refs_suffix(output, related.evidence_refs())?;
            writeln!(output).map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_related_location_omissions<W: Write>(
    output: &mut BoundedWriter<W>,
    indent: &str,
    omissions: RelatedLocationOmissions,
) -> Result<(), PolicyRenderError> {
    match omissions {
        RelatedLocationOmissions::Known(0) => return Ok(()),
        RelatedLocationOmissions::Known(count) => {
            writeln!(
                output,
                "{indent}Related locations omitted: at least {count}"
            )
        }
        RelatedLocationOmissions::Unknown => {
            writeln!(output, "{indent}Related locations omitted: unknown")
        }
    }
    .map_err(map_io_error)
}

/// Name the verdicts this run could not publish.
///
/// The audit view names each one -- which assertion, which group partition,
/// which obligation kind, and the typed reasons -- because that is what makes
/// a blocked claim addressable. The scan view states the count only, the same
/// way it states a completion rather than every reason behind it: a reader who
/// wants the list runs `--verbose`.
fn write_subject_verdicts<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
) -> Result<(), PolicyRenderError> {
    let Some(subjects) = run.subjects() else {
        return Ok(());
    };
    let selected = subjects
        .entries
        .iter()
        .filter(|entry| matches!(entry.verdict, SubjectVerdict::Selected { .. }))
        .count();
    let complete = subjects
        .entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.verdict,
                SubjectVerdict::Selected {
                    further_findings_absent: FurtherFindingsAbsent::Complete,
                    ..
                }
            )
        })
        .count();
    let undecided = subjects
        .entries
        .iter()
        .filter(|entry| matches!(entry.verdict, SubjectVerdict::Undecided { .. }))
        .count();
    write!(
        output,
        "subjects: {selected} selected ({complete} with complete absence), {undecided} undecided"
    )
    .map_err(map_io_error)?;
    if subjects.omitted.selected > 0 || subjects.omitted.undecided > 0 {
        write!(
            output,
            "; omitted {} selected, {} undecided",
            subjects.omitted.selected, subjects.omitted.undecided
        )
        .map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)?;
    for selector in &subjects.selectors {
        writeln!(
            output,
            "  selector {}: {}",
            escape_terminal_text(&selector.selector),
            selector.enumeration.as_str(),
        )
        .map_err(map_io_error)?;
    }
    for entry in &subjects.entries {
        if let SubjectVerdict::Undecided { reasons, .. } = &entry.verdict {
            let span = entry
                .location
                .byte_span()
                .expect("subject verdict locations have spans");
            writeln!(
                output,
                "  undecided {}:{}-{} selector {}: {}",
                escape_terminal_text(entry.location.path()),
                span.start(),
                span.end(),
                escape_terminal_text(&entry.selector),
                escape_terminal_text(&reasons.join(", "))
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_run_obligations<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
    detail: HumanRenderDetail,
) -> Result<(), PolicyRenderError> {
    if run.obligations().is_empty() && !run.obligations_truncated() {
        return Ok(());
    }
    let policy_id = escape_terminal_text(run.policy_id().as_str()).to_string();
    if detail == HumanRenderDetail::Concise {
        write!(
            output,
            "policy {policy_id} obligations: {} unmet verdict{}",
            run.obligations().len(),
            if run.obligations().len() == 1 {
                ""
            } else {
                "s"
            },
        )
        .map_err(map_io_error)?;
        if run.obligations_truncated() {
            write!(
                output,
                "; at least {} omitted",
                run.omitted_obligations_lower_bound(),
            )
            .map_err(map_io_error)?;
        }
        return writeln!(output).map_err(map_io_error);
    }
    for obligation in run.obligations() {
        write_run_obligation(output, policy_id.as_str(), obligation)?;
    }
    if run.obligations_truncated() {
        writeln!(
            output,
            "policy {policy_id} obligations truncated: at least {} omitted",
            run.omitted_obligations_lower_bound(),
        )
        .map_err(map_io_error)?;
    }
    Ok(())
}

fn write_run_obligation<W: Write>(
    output: &mut BoundedWriter<W>,
    policy_id: &str,
    obligation: &PolicyObligation,
) -> Result<(), PolicyRenderError> {
    write!(
        output,
        "policy {policy_id} obligation: assertion {} published no verdict for group {}",
        escape_terminal_text(obligation.assertion()),
        escape_terminal_text(obligation.group()),
    )
    .map_err(map_io_error)?;
    if let Some(key) = obligation.group_key() {
        write!(output, " key {}", escape_terminal_text(key)).map_err(map_io_error)?;
    }
    // The partitions are what make an analysis-backed obligation addressable:
    // the reasons say a solve did not finish, and these say which one.
    for (index, partition) in obligation.partitions().iter().enumerate() {
        write!(
            output,
            "{} {} {}",
            if index == 0 {
                " in analysis partition"
            } else {
                ","
            },
            escape_terminal_text(partition.family()),
            escape_terminal_text(partition.root()),
        )
        .map_err(map_io_error)?;
    }
    if obligation.partitions_truncated() {
        write!(output, ", ...").map_err(map_io_error)?;
    }
    write!(output, ": {} (", obligation.kind().as_str()).map_err(map_io_error)?;
    for (index, reason) in obligation.reasons().iter().enumerate() {
        if index > 0 {
            write!(output, ", ").map_err(map_io_error)?;
        }
        write!(output, "{}", incomplete_reason(*reason)).map_err(map_io_error)?;
    }
    write!(output, ")").map_err(map_io_error)?;
    if let Some(reason) = obligation.declared_reason() {
        write!(output, ": {}", escape_terminal_text(reason)).map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)
}

fn write_gap_sites<W: Write>(
    output: &mut BoundedWriter<W>,
    completion: &PolicyRunCompletion,
) -> Result<(), PolicyRenderError> {
    if let PolicyRunCompletion::Inconclusive {
        gap_sites: Some(sites),
        ..
    } = completion
    {
        for item in &sites.items {
            match item {
                brokk_bifrost_policy_api::PolicyGapSite::Run {
                    reason,
                    cause,
                    occurrences,
                } => {
                    write!(
                        output,
                        "    (run): {}: {}",
                        reason.label(),
                        escape_terminal_text(cause.trim_end())
                    )
                    .map_err(map_io_error)?;
                    if *occurrences > 1 {
                        write!(output, " x{occurrences}").map_err(map_io_error)?;
                    }
                }
                brokk_bifrost_policy_api::PolicyGapSite::Site {
                    reason,
                    file,
                    location,
                    cause,
                    occurrences,
                } => {
                    write!(output, "    {}", escape_terminal_text(file)).map_err(map_io_error)?;
                    if let Some(location) = location {
                        if let (Some(start), Some(end)) = (location.start_line, location.end_line) {
                            write!(output, ":{start}-{end}").map_err(map_io_error)?;
                        }
                        if let Some(callable) = &location.callable {
                            write!(output, " [{}]", escape_terminal_text(callable))
                                .map_err(map_io_error)?;
                        }
                    }
                    write!(
                        output,
                        ": {}: {}",
                        reason.label(),
                        escape_terminal_text(cause.trim_end())
                    )
                    .map_err(map_io_error)?;
                    if *occurrences > 1 {
                        write!(output, " x{occurrences}").map_err(map_io_error)?;
                    }
                }
            }
            writeln!(output).map_err(map_io_error)?;
        }
        if sites.omitted_count > 0 {
            writeln!(
                output,
                "    ... and {} more gap observations omitted",
                sites.omitted_count
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_run_completion<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
    policy_name: &str,
) -> Result<(), PolicyRenderError> {
    write!(
        output,
        "policy {} ({}): ",
        escape_terminal_text(run.policy_id().as_str()),
        escape_terminal_text(policy_name),
    )
    .map_err(map_io_error)?;
    write_completion_state(output, run)?;
    if let Some(engine) = run.engine() {
        write!(
            output,
            "; engine: {}",
            escape_terminal_text(&engine.render())
        )
        .map_err(map_io_error)?;
    }
    if let Some(scope) = run.scope() {
        write_run_scope(output, scope)?;
    }
    if run.diagnostics_truncated() {
        write!(output, "; diagnostics truncated").map_err(map_io_error)?;
    }
    if matches!(run.completion(), PolicyRunCompletion::NotRun { .. }) {
        return writeln!(output).map_err(map_io_error);
    }
    if run.completion().is_reliable() {
        writeln!(output, "; non-exhaustive").map_err(map_io_error)?;
    } else {
        writeln!(output, "; non-clean").map_err(map_io_error)?;
    }
    write_gap_sites(output, run.completion())
}

fn write_complete_run_scope<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
    policy_name: &str,
) -> Result<(), PolicyRenderError> {
    write!(
        output,
        "policy {} ({}): ",
        escape_terminal_text(run.policy_id().as_str()),
        escape_terminal_text(policy_name),
    )
    .map_err(map_io_error)?;
    write_completion_state(output, run)?;
    if let Some(engine) = run.engine() {
        write!(
            output,
            "; engine: {}",
            escape_terminal_text(&engine.render())
        )
        .map_err(map_io_error)?;
    }
    if let Some(scope) = run.scope() {
        write_run_scope(output, scope)?;
    }
    writeln!(output).map_err(map_io_error)
}

/// The scope a run states beside its completion: a range-scoped run names the
/// procedure ranges it examined, a selected-roots run names the files selected
/// for reporting, and a workspace run states any resident-fallback attribution and
/// widening reasons.
fn write_run_scope<W: Write>(
    output: &mut BoundedWriter<W>,
    scope: &PolicyRunScope,
) -> Result<(), PolicyRenderError> {
    match scope.kind() {
        PolicyRunScopeKind::ChangedRange => write!(
            output,
            "; range-scoped: {} procedures examined",
            scope.examined_procedures().len()
        ),
        PolicyRunScopeKind::Workspace => {
            if scope.is_resident_workspace_fallback() {
                write!(output, "; scope: workspace (resident fallback)")
            } else {
                write!(output, "; scope: workspace")
            }
        }
        PolicyRunScopeKind::SelectedRoots => {
            let seed_files = scope.seed_files();
            write!(
                output,
                "; selected-roots: {} seed file{}",
                seed_files.len(),
                plural_suffix(seed_files.len()),
            )
        }
    }
    .map_err(map_io_error)?;
    for procedure in scope.examined_procedures() {
        let span = procedure
            .byte_span()
            .expect("examined procedure has a byte span");
        write!(
            output,
            "; {}:{}..{}",
            escape_terminal_text(procedure.path()),
            span.start(),
            span.end()
        )
        .map_err(map_io_error)?;
    }
    for seed_file in scope.seed_files() {
        write!(output, "; {}", escape_terminal_text(seed_file.as_str())).map_err(map_io_error)?;
    }
    for reason in scope.widened() {
        write!(output, "; widened: {}", escape_terminal_text(reason)).map_err(map_io_error)?;
    }
    Ok(())
}

fn write_completion_state<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
) -> Result<(), PolicyRenderError> {
    match run.completion() {
        PolicyRunCompletion::Complete => write!(output, "complete").map_err(map_io_error)?,
        PolicyRunCompletion::ProvenSubset { codes } => {
            write!(output, "proven subset (not exhaustive; ").map_err(map_io_error)?;
            for (index, code) in codes.iter().enumerate() {
                if index > 0 {
                    write!(output, ", ").map_err(map_io_error)?;
                }
                write!(output, "{}", code.as_str()).map_err(map_io_error)?;
            }
            write!(output, ")").map_err(map_io_error)?;
        }
        PolicyRunCompletion::ProvenBySummary => {
            write!(
                output,
                "proven by summary (precise via authored models, not exhaustive from analyzed code)"
            )
            .map_err(map_io_error)?;
            for closure in run.authored_arm_closures() {
                write!(
                    output,
                    "; authored arm closure model {} content {} contract {}",
                    escape_terminal_text(closure.model()),
                    escape_terminal_text(closure.content()),
                    closure.contract_version(),
                )
                .map_err(map_io_error)?;
            }
        }
        PolicyRunCompletion::Inconclusive { reasons, .. } => {
            write!(output, "inconclusive (").map_err(map_io_error)?;
            for (index, reason) in reasons.iter().enumerate() {
                if index > 0 {
                    write!(output, ", ").map_err(map_io_error)?;
                }
                write!(output, "{}", incomplete_reason(*reason)).map_err(map_io_error)?;
            }
            write!(output, ")").map_err(map_io_error)?;
        }
        PolicyRunCompletion::NotRun {
            unavailable_capabilities,
            selected_by,
        } => {
            let selection = match selected_by {
                PolicySelectionProvenance::ExplicitPolicyId => "explicit policy ID",
                PolicySelectionProvenance::PackCategoryOrDefault => {
                    "pack, category, or default selection"
                }
            };
            write!(output, "not run (selected by {selection}; ").map_err(map_io_error)?;
            for (index, capability) in unavailable_capabilities.iter().enumerate() {
                if index > 0 {
                    write!(output, "; ").map_err(map_io_error)?;
                }
                write!(
                    output,
                    "{}: {}",
                    escape_terminal_text(&capability.label),
                    escape_terminal_text(&capability.reason),
                )
                .map_err(map_io_error)?;
            }
            write!(output, ")").map_err(map_io_error)?;
        }
        PolicyRunCompletion::Unsupported { capability } => {
            write!(output, "unsupported: ").map_err(map_io_error)?;
            write_capability(output, capability)?;
        }
        PolicyRunCompletion::Failed { reasons } => {
            write!(output, "failed (").map_err(map_io_error)?;
            for (index, reason) in reasons.iter().enumerate() {
                if index > 0 {
                    write!(output, ", ").map_err(map_io_error)?;
                }
                write!(output, "{}", failure_reason(*reason)).map_err(map_io_error)?;
            }
            write!(output, ")").map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_not_run_policies<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    let not_run = report
        .runs()
        .iter()
        .filter(|run| matches!(run.completion(), PolicyRunCompletion::NotRun { .. }))
        .collect::<Vec<_>>();
    if not_run.is_empty() {
        return Ok(());
    }
    writeln!(output, "\nPolicies not run").map_err(map_io_error)?;
    for run in not_run {
        let rule = report
            .rules()
            .iter()
            .find(|rule| {
                rule.policy_id() == run.policy_id()
                    && rule.policy_hash() == run.policy_hash()
                    && rule.analysis_type() == run.analysis_type()
            })
            .ok_or(PolicyRenderError::InvalidCanonicalReport {
                detail: "policy run has no matching rule descriptor",
            })?;
        write_run_completion(output, run, rule.name())?;
    }
    Ok(())
}

fn write_capability<W: Write>(
    output: &mut BoundedWriter<W>,
    capability: &PolicyCapability,
) -> Result<(), PolicyRenderError> {
    match capability {
        PolicyCapability::TaintEvaluation => {
            write!(output, "taint policy compilation").map_err(map_io_error)?;
        }
        PolicyCapability::TypestateEvaluation => {
            write!(output, "typestate policy compilation").map_err(map_io_error)?;
        }
        PolicyCapability::QueryFeature { language, feature } => {
            write!(
                output,
                "query feature {}:{}",
                escape_terminal_text(language),
                escape_terminal_text(feature),
            )
            .map_err(map_io_error)?;
        }
        PolicyCapability::QueryDomain {
            domain,
            capability,
            reason,
        } => {
            write!(output, "query domain {}", escape_terminal_text(domain))
                .map_err(map_io_error)?;
            if let Some(capability) = capability {
                write!(output, ":{}", escape_terminal_text(capability)).map_err(map_io_error)?;
            }
            write!(output, " ({})", escape_terminal_text(reason)).map_err(map_io_error)?;
        }
    }
    Ok(())
}

/// What this run reused instead of recomputing, in one line.
///
/// Verbose only, and never part of the concise summary: reuse is a
/// measurement of the run, not a statement about the workspace, and a reader
/// comparing two runs of the same tree must see the same summary whether or
/// not either of them reused anything.
fn write_incremental_review<W: Write>(
    output: &mut BoundedWriter<W>,
    review: &PolicyIncrementalReview,
) -> Result<(), PolicyRenderError> {
    let widened = review
        .policies()
        .iter()
        .filter(|run| run.widen_reason.is_some())
        .count();
    writeln!(
        output,
        "incremental: base {}, {} of {} units reused, {} recomputed, {widened} polic{} evaluated in full",
        review.base().stable_label(),
        review.reused_units(),
        review.reused_units() + review.recomputed_units(),
        review.recomputed_units(),
        if widened == 1 { "y" } else { "ies" },
    )
    .map_err(map_io_error)
}

fn write_summary<W: Write>(
    output: &mut BoundedWriter<W>,
    report: &PolicyReportDocument,
) -> Result<(), PolicyRenderError> {
    let retained_scoped_count = report
        .runs()
        .iter()
        .flat_map(PolicyRun::findings)
        .filter(|finding| finding.scope().is_some())
        .count();
    let active_finding_count = report
        .runs()
        .iter()
        .flat_map(PolicyRun::findings)
        .filter(|finding| is_active_finding(report, finding))
        .count();
    let suppressed_finding_count = report
        .suppressions()
        .iter()
        .filter(|review| review.applied())
        .count();
    let orphaned_count = report
        .suppressions()
        .iter()
        .filter(|review| review.is_orphaned())
        .count();
    let unattributable_count = report
        .suppressions()
        .iter()
        .filter(|review| review.orphan_state() == PolicySuppressionOrphanState::PathUnrecorded)
        .count();
    let expired_count = report
        .suppressions()
        .iter()
        .filter(|review| review.temporal_state() == PolicySuppressionTemporalState::Expired)
        .count();
    let drifted_count = report
        .suppressions()
        .iter()
        .filter(|review| review.policy_hash_state() == PolicySuppressionPolicyHashState::Drifted)
        .count();
    let unproven_count = report
        .suppressions()
        .iter()
        .filter(|review| {
            matches!(
                review.match_state(),
                PolicySuppressionMatchState::CurrentFindingNotStrong
                    | PolicySuppressionMatchState::PolicyNotEvaluated
                    | PolicySuppressionMatchState::PolicyIncomplete
            )
        })
        .count();
    let result_omitted_count = report
        .suppressions()
        .iter()
        .filter(|review| review.result_omitted())
        .count();
    let mut complete = 0_usize;
    let mut proven_subset = 0_usize;
    let mut proven_by_summary = 0_usize;
    let mut inconclusive = 0_usize;
    let mut not_run = 0_usize;
    let mut unsupported = 0_usize;
    let mut failed = 0_usize;
    for run in report.runs() {
        match run.completion() {
            PolicyRunCompletion::Complete => complete = complete.saturating_add(1),
            PolicyRunCompletion::ProvenSubset { .. } => {
                proven_subset = proven_subset.saturating_add(1);
            }
            PolicyRunCompletion::ProvenBySummary => {
                proven_by_summary = proven_by_summary.saturating_add(1);
            }
            PolicyRunCompletion::Inconclusive { .. } => {
                inconclusive = inconclusive.saturating_add(1);
            }
            PolicyRunCompletion::NotRun { .. } => not_run = not_run.saturating_add(1),
            PolicyRunCompletion::Unsupported { .. } => {
                unsupported = unsupported.saturating_add(1);
            }
            PolicyRunCompletion::Failed { .. } => failed = failed.saturating_add(1),
        }
    }

    write!(
        output,
        "summary: {active_finding_count} active finding{}; {suppressed_finding_count} suppressed finding{}",
        plural_suffix(active_finding_count),
        plural_suffix(suppressed_finding_count),
    )
    .map_err(map_io_error)?;
    write_summary_count(output, retained_scoped_count, "scoped finding")?;
    let unmatched_scope_count = report
        .scope()
        .iter()
        .filter(|review| !review.applied())
        .count();
    write_summary_count(output, unmatched_scope_count, "unmatched scope entry")?;
    let scope_result_omitted_count = report
        .scope()
        .iter()
        .filter(|review| review.result_omitted())
        .count();
    write_summary_count(output, scope_result_omitted_count, "omitted scope result")?;
    write_summary_count(output, orphaned_count, "orphaned suppression record")?;
    write_summary_count(
        output,
        unattributable_count,
        "unresolved pathless suppression record",
    )?;
    write_summary_count(output, expired_count, "expired suppression review")?;
    write_summary_count(
        output,
        drifted_count,
        "policy-hash-drifted suppression review",
    )?;
    write_summary_count(output, unproven_count, "unproven suppression review")?;
    write_summary_count(output, result_omitted_count, "omitted suppression result")?;
    if let Some(review) = report.baseline() {
        write!(
            output,
            "; baseline: {} accepted of {} entries via {}",
            review.applied_count(),
            review.entry_count(),
            escape_terminal_text(review.document_path()),
        )
        .map_err(map_io_error)?;
        write_summary_count(
            output,
            usize::try_from(review.drifted_count()).unwrap_or(usize::MAX),
            "policy-hash-drifted baseline entry",
        )?;
        write_summary_count(
            output,
            usize::try_from(review.stale_count()).unwrap_or(usize::MAX),
            "stale baseline entry",
        )?;
        write_summary_count(
            output,
            usize::try_from(review.result_omitted_count()).unwrap_or(usize::MAX),
            "omitted baseline result",
        )?;
    }
    if let Some(review) = report.diff() {
        if review.degraded() {
            write!(
                output,
                "; diff base {} aggregate verdict unreliable; unqualified policies use full gating",
                escape_terminal_text(review.base_revision()),
            )
            .map_err(map_io_error)?;
        }
        write!(
            output,
            "; diff: {} new, {} persisting, {} fixed against {}; {} unqualified policies",
            review.new_count(),
            review.persisting_count(),
            review.fixed_count(),
            escape_terminal_text(review.base_revision()),
            review.unqualified_policies().len(),
        )
        .map_err(map_io_error)?;
        write_diff_unqualified_policies(output, review)?;
    }
    if let Some(review) = report.packs() {
        write_dependency_pack_summary(output, review)?;
    }
    if report.runs().is_empty() {
        write!(output, "; 0 policy runs").map_err(map_io_error)?;
    } else {
        write_run_count(output, complete, "complete")?;
        write_run_count(output, proven_subset, "proven-subset (not exhaustive)")?;
        write_run_count(
            output,
            proven_by_summary,
            "proven-by-summary (authored models)",
        )?;
        write_run_count(output, inconclusive, "inconclusive")?;
        write_run_count(output, not_run, "not-run")?;
        write_run_count(output, unsupported, "unsupported")?;
        write_run_count(output, failed, "failed")?;
    }

    let all_complete = complete == report.runs().len()
        && report.diagnostics().is_empty()
        && !report.diagnostics_truncated();
    if all_complete && active_finding_count == 0 {
        write!(output, "; clean").map_err(map_io_error)?;
    } else if !all_complete {
        write!(output, "; non-clean").map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)
}

fn write_dependency_pack_summary<W: Write>(
    output: &mut BoundedWriter<W>,
    review: &PolicyPackActivationReview,
) -> Result<(), PolicyRenderError> {
    let (mode, coverage, ecosystems) = dependency_pack_labels(review);
    write!(
        output,
        "; dependency packs: mode {}; {}; ecosystems {}",
        mode, coverage, ecosystems,
    )
    .map_err(map_io_error)?;
    // The summary names each decision; its reason is on the decision's own
    // `Decision:` line. Every language with a standard-library pack now has a
    // decision (#3464), so repeating reasons here would make this one line
    // grow with the workspace's languages.
    if !review.decisions().is_empty() {
        write!(output, "; decisions ").map_err(map_io_error)?;
        for (index, decision) in review.decisions().iter().enumerate() {
            if index > 0 {
                write!(output, ", ").map_err(map_io_error)?;
            }
            write!(
                output,
                "{}={}",
                escape_terminal_text(decision.pack()),
                policy_pack_decision_status(decision.status()),
            )
            .map_err(map_io_error)?;
        }
        if review.decisions_truncated() {
            write!(output, ", ... (decisions truncated)").map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn write_diff_unqualified_policies<W: Write>(
    output: &mut BoundedWriter<W>,
    review: &PolicyDiffReview,
) -> Result<(), PolicyRenderError> {
    for policy in review.unqualified_policies() {
        writeln!(
            output,
            "  Diff evidence unqualified for {} ({}): {}",
            escape_terminal_text(policy.policy_id().as_str()),
            escape_terminal_text(policy.completion()),
            escape_terminal_text(policy.completion_detail()),
        )
        .map_err(map_io_error)?;
        for diagnostic in policy.diagnostics() {
            writeln!(
                output,
                "    Diagnostic: {}",
                escape_terminal_text(diagnostic),
            )
            .map_err(map_io_error)?;
        }
    }
    Ok(())
}

fn dependency_pack_labels(
    review: &PolicyPackActivationReview,
) -> (&'static str, &'static str, String) {
    (
        dependency_pack_activation_mode(review.dependency_mode()),
        if review.complete() {
            "complete"
        } else {
            "incomplete"
        },
        if review.ecosystems().is_empty() {
            "none".to_owned()
        } else {
            review.ecosystems().join(",")
        },
    )
}

const fn dependency_pack_activation_mode(mode: PolicyDependencyPackActivationMode) -> &'static str {
    match mode {
        PolicyDependencyPackActivationMode::Default => "default",
        PolicyDependencyPackActivationMode::Configured => "configured",
        PolicyDependencyPackActivationMode::Disabled => "disabled",
    }
}

const fn policy_pack_decision_status(status: PolicyPackDecisionStatus) -> &'static str {
    match status {
        PolicyPackDecisionStatus::Selected => "selected",
        PolicyPackDecisionStatus::VersionMismatch => "version-mismatch",
        PolicyPackDecisionStatus::Missing => "missing",
        PolicyPackDecisionStatus::Incompatible => "incompatible",
        PolicyPackDecisionStatus::Rejected => "rejected",
    }
}

fn write_summary_count<W: Write>(
    output: &mut BoundedWriter<W>,
    count: usize,
    label: &str,
) -> Result<(), PolicyRenderError> {
    write_count(output, count, label, "")
}

fn write_run_count<W: Write>(
    output: &mut BoundedWriter<W>,
    count: usize,
    state: &str,
) -> Result<(), PolicyRenderError> {
    write_count(output, count, state, " policy run")
}

fn write_count<W: Write>(
    output: &mut BoundedWriter<W>,
    count: usize,
    label: &str,
    suffix: &str,
) -> Result<(), PolicyRenderError> {
    if count > 0 {
        let (label, plural) = if count != 1
            && suffix.is_empty()
            && let Some(label) = label.strip_suffix(" entry")
        {
            (label, " entries")
        } else {
            (label, plural_suffix(count))
        };
        write!(output, "; {count} {label}{suffix}{plural}").map_err(map_io_error)?;
    }
    Ok(())
}

/// Source sites listed per endpoint in the concise view; the rest are counted.
const MAX_CONCISE_SELECTOR_GAP_SITES: usize = 3;

/// One endpoint's incomplete discovery within one run, merged across every
/// selector gap that names the same endpoint.
struct MergedSelectorGap<'a> {
    endpoint: &'a str,
    severity: PolicyDiagnosticSeverity,
    impact: PolicyDiagnosticImpact,
    codes: Vec<(&'a str, u64)>,
    sites: Vec<&'a (String, Option<usize>)>,
}

/// Merge a run's selector-gap diagnostics by endpoint, in first-seen order.
/// Two selectors can share one display name, and a file-scoped selection
/// records one gap per file, so the endpoint is the unit a reader acts on.
fn merged_selector_gaps(run: &PolicyRun) -> Vec<MergedSelectorGap<'_>> {
    let mut merged = Vec::<MergedSelectorGap<'_>>::new();
    for diagnostic in run.diagnostics() {
        let Some(gap) = diagnostic.selector_gap() else {
            continue;
        };
        let index = match merged
            .iter()
            .position(|entry| entry.endpoint == gap.endpoint())
        {
            Some(index) => index,
            None => {
                merged.push(MergedSelectorGap {
                    endpoint: gap.endpoint(),
                    severity: diagnostic.severity(),
                    impact: diagnostic.impact(),
                    codes: Vec::new(),
                    sites: Vec::new(),
                });
                merged.len() - 1
            }
        };
        let entry = &mut merged[index];
        for (code, count) in gap.codes() {
            match entry.codes.iter_mut().find(|(known, _)| *known == code) {
                Some((_, total)) => *total = total.saturating_add(*count),
                None => entry.codes.push((code, *count)),
            }
        }
        entry.sites.extend(gap.sites());
    }
    for entry in &mut merged {
        entry.codes.sort();
        entry.sites.sort();
        entry.sites.dedup();
    }
    merged
}

fn write_selector_gap<W: Write>(
    output: &mut BoundedWriter<W>,
    run: &PolicyRun,
    gap: &MergedSelectorGap<'_>,
) -> Result<(), PolicyRenderError> {
    write!(
        output,
        "  {} [{}; {}] {}: discovery incomplete:",
        escape_terminal_text(run.policy_id().as_str()),
        diagnostic_severity(gap.severity),
        diagnostic_impact(gap.impact),
        escape_terminal_text(gap.endpoint),
    )
    .map_err(map_io_error)?;
    for (index, (code, count)) in gap.codes.iter().enumerate() {
        let separator = if index == 0 { " " } else { ", " };
        write!(output, "{separator}{count} {}", escape_terminal_text(code))
            .map_err(map_io_error)?;
    }
    for (index, (path, line)) in gap
        .sites
        .iter()
        .take(MAX_CONCISE_SELECTOR_GAP_SITES)
        .map(|site| (&site.0, site.1))
        .enumerate()
    {
        let separator = if index == 0 { " at " } else { ", " };
        write!(output, "{separator}{}", escape_terminal_text(path)).map_err(map_io_error)?;
        if let Some(line) = line {
            write!(output, ":{line}").map_err(map_io_error)?;
        }
    }
    let unlisted = gap
        .sites
        .len()
        .saturating_sub(MAX_CONCISE_SELECTOR_GAP_SITES);
    if unlisted > 0 {
        write!(
            output,
            ", and {unlisted} more site{}",
            plural_suffix(unlisted)
        )
        .map_err(map_io_error)?;
    }
    writeln!(output).map_err(map_io_error)
}

fn write_location<W: Write>(
    output: &mut BoundedWriter<W>,
    location: &PolicySourceLocation,
) -> io::Result<()> {
    write!(output, "{}", escape_terminal_text(location.path()))?;
    if let Some(region) = location.region() {
        write!(output, ":{}:{}", region.start_line(), region.start_column())?;
    }
    Ok(())
}

const fn identity_stability(value: FindingIdentityStability) -> &'static str {
    match value {
        FindingIdentityStability::Strong => "strong",
        FindingIdentityStability::Weak => "weak",
    }
}

const fn schema_version_origin(value: SchemaVersionOrigin) -> &'static str {
    match value {
        SchemaVersionOrigin::Explicit => "explicit",
        SchemaVersionOrigin::ImplicitCompatible => "implicit_compatible",
        SchemaVersionOrigin::ReferencedDocumentExplicit => "referenced_document_explicit",
    }
}

const fn cvss_version(value: CvssVersion) -> &'static str {
    match value {
        CvssVersion::V4_0 => "4.0",
    }
}

const fn query_result_kind(value: &PolicyQueryResultRef) -> &'static str {
    match value {
        PolicyQueryResultRef::Procedure { .. } => "procedure source owner",
        PolicyQueryResultRef::DependencyEvidence { .. } => "dependency_evidence",
        PolicyQueryResultRef::ConfigurationFact { .. } => "configuration_fact",
        PolicyQueryResultRef::GenerationSite { .. } => "generation_site",
        PolicyQueryResultRef::Export { .. } => "export",
        PolicyQueryResultRef::CrossDomain { .. } => "cross_domain",
        PolicyQueryResultRef::PythonHierarchyFact { .. } => "python_hierarchy_fact",
        PolicyQueryResultRef::Directive { .. } => "directive",
        PolicyQueryResultRef::StructuralMatch { .. } => "structural_match",
        PolicyQueryResultRef::Binding { .. } => "binding",
        PolicyQueryResultRef::LexicalScope { .. } => "lexical_scope",
        PolicyQueryResultRef::Occurrence { .. } => "occurrence",
        PolicyQueryResultRef::Declaration { .. } => "declaration",
        PolicyQueryResultRef::File { .. } => "file",
        PolicyQueryResultRef::ReferenceSite { .. } => "reference_site",
        PolicyQueryResultRef::ReferenceEdge { .. } => "reference_edge",
        PolicyQueryResultRef::CallSite { .. } => "call_site",
        PolicyQueryResultRef::ExpressionSite { .. } => "expression_site",
        PolicyQueryResultRef::JsxAttributeValue { .. } => "jsx_attribute_value",
        PolicyQueryResultRef::MemberTargetAnalysis { .. } => "member_target_analysis",
        PolicyQueryResultRef::FieldWriteValue { .. } => "field_write_value",
        PolicyQueryResultRef::ReceiverAnalysis { .. } => "receiver_analysis",
        PolicyQueryResultRef::Unsupported { .. } => "unsupported",
    }
}

const fn endpoint_phase(value: EndpointObservationPhase) -> &'static str {
    value.label()
}

const fn query_proof(value: PolicyQueryProof) -> &'static str {
    match value {
        PolicyQueryProof::Exact => "exact",
        PolicyQueryProof::Resolved => "resolved",
        PolicyQueryProof::NameBased => "name_based",
        PolicyQueryProof::Ambiguous => "ambiguous",
        PolicyQueryProof::Unknown => "unknown",
    }
}

const fn diagnostic_severity(value: PolicyDiagnosticSeverity) -> &'static str {
    match value {
        PolicyDiagnosticSeverity::Note => "note",
        PolicyDiagnosticSeverity::Warning => "warning",
        PolicyDiagnosticSeverity::Error => "error",
    }
}

const fn diagnostic_impact(value: PolicyDiagnosticImpact) -> &'static str {
    match value {
        PolicyDiagnosticImpact::Advisory => "advisory",
        PolicyDiagnosticImpact::DeclaredNonExhaustive => "declared_non_exhaustive",
        PolicyDiagnosticImpact::FindingPartial => "finding_partial",
        PolicyDiagnosticImpact::RunIncomplete => "run_incomplete",
        PolicyDiagnosticImpact::RunUnsupported => "run_unsupported",
        PolicyDiagnosticImpact::RunFailed => "run_failed",
    }
}

const fn match_result_domain(value: MatchResultDomain) -> &'static str {
    match value {
        MatchResultDomain::Directive => "directive",
        MatchResultDomain::StructuralMatch => "structural_match",
        MatchResultDomain::Declaration => "declaration",
        MatchResultDomain::File => "file",
        MatchResultDomain::ReferenceSite => "reference_site",
        MatchResultDomain::CallSite => "call_site",
        MatchResultDomain::ExpressionSite => "expression_site",
        MatchResultDomain::JsxAttributeValue => "jsx_attribute_value",
        MatchResultDomain::FieldWriteValue => "field_write_value",
        MatchResultDomain::Occurrence => "occurrence",
        MatchResultDomain::LexicalScope => "lexical_scope",
        MatchResultDomain::Binding => "binding",
        MatchResultDomain::ResolutionCandidate => "resolution_candidate",
        MatchResultDomain::GenerationSite => "generation_site",
        MatchResultDomain::Export => "export",
        MatchResultDomain::DeclarationState => "declaration_state",
        MatchResultDomain::ReferenceEdge => "reference edge",
        MatchResultDomain::QualifiedPath => "qualified_path",
        MatchResultDomain::PathSegment => "path_segment",
        MatchResultDomain::DependencyEvidence => "dependency_evidence",
        MatchResultDomain::ConfigurationFact => "configuration_fact",
        MatchResultDomain::CrossDomain => "cross_domain",
    }
}

const fn location_relationship(value: PolicyLocationRelationship) -> &'static str {
    match value {
        PolicyLocationRelationship::Source => "source",
        PolicyLocationRelationship::Sink => "sink",
        PolicyLocationRelationship::Origin => "origin",
        PolicyLocationRelationship::Evidence => "evidence",
        PolicyLocationRelationship::WitnessStep => "witness_step",
        PolicyLocationRelationship::Declaration => "declaration",
        PolicyLocationRelationship::CallTarget => "call_target",
        PolicyLocationRelationship::Subject => "subject",
        PolicyLocationRelationship::ExpectedOccurrence => "expected_occurrence",
        PolicyLocationRelationship::AlsoFailsAt => "also_fails_at",
        PolicyLocationRelationship::SelectedCandidate => "selected_candidate",
        PolicyLocationRelationship::ConsideredCandidate => "considered_candidate",
        PolicyLocationRelationship::BindingOf => "binding_of",
        PolicyLocationRelationship::GenerationSite => "generation_site",
        PolicyLocationRelationship::GeneratedDeclaration => "generated_declaration",
        PolicyLocationRelationship::DeclaringScope => "declaring_scope",
        PolicyLocationRelationship::ActualOccurrence => "actual_occurrence",
        PolicyLocationRelationship::StoreWrite => "store_write",
    }
}

const fn cvss_nomenclature(value: CvssNomenclature) -> &'static str {
    match value {
        CvssNomenclature::B => "B",
        CvssNomenclature::BT => "BT",
        CvssNomenclature::BE => "BE",
        CvssNomenclature::BTE => "BTE",
    }
}

const fn cvss_severity(value: CvssSeverity) -> &'static str {
    match value {
        CvssSeverity::None => "None",
        CvssSeverity::Low => "Low",
        CvssSeverity::Medium => "Medium",
        CvssSeverity::High => "High",
        CvssSeverity::Critical => "Critical",
    }
}

const fn incomplete_reason(value: PolicyIncompleteReason) -> &'static str {
    value.label()
}

const fn failure_reason(value: PolicyFailureReason) -> &'static str {
    match value {
        PolicyFailureReason::EndpointRoleUnresolved => "endpoint_role_unresolved",
        PolicyFailureReason::InvalidExecutionPlan => "invalid_execution_plan",
        PolicyFailureReason::WorkspaceSnapshotUnavailable => "workspace_snapshot_unavailable",
        PolicyFailureReason::SourceReadFailed => "source_read_failed",
        PolicyFailureReason::WorkspaceIo => "workspace_io",
        PolicyFailureReason::AmbiguousEndpointDominance => "ambiguous_endpoint_dominance",
        PolicyFailureReason::AmbiguousTypestateBinding => "ambiguous_typestate_binding",
        PolicyFailureReason::ConflictingOrganizationalRiskOverlay => {
            "conflicting_organizational_risk_overlay"
        }
        PolicyFailureReason::InternalInvariant => "internal_invariant",
    }
}

fn diff_disposition(value: FindingDiffDisposition) -> &'static str {
    match value {
        FindingDiffDisposition::New => "new",
        FindingDiffDisposition::Persisting => "persisting",
    }
}

fn report_diagnostic_code(value: super::super::PolicyReportDiagnosticCode) -> &'static str {
    use super::super::PolicyReportDiagnosticCode as Code;
    match value {
        Code::WorkspaceSnapshotDeadlineExceeded => "workspace-snapshot-deadline-exceeded",
        Code::DiffBaseDeadlineExceeded => "diff-base-deadline-exceeded",
        Code::DiffBaseUnreliable => "diff-base-unreliable",
        Code::DiffBasePolicyUnqualified => "diff-base-policy-unqualified",
        Code::SuppressionLoadFailed => "suppression-load-failed",
        Code::SuppressionAuditRetentionExceeded => "suppression-audit-retention-exceeded",
        Code::ScopeLoadFailed => "scope-load-failed",
        Code::ScopeAuditRetentionExceeded => "scope-audit-retention-exceeded",
        Code::BaselineLoadFailed => "baseline-load-failed",
        Code::BaselineAuditRetentionExceeded => "baseline-audit-retention-exceeded",
        Code::PacksLoadFailed => "packs-load-failed",
        Code::PackActivationFailed => "pack-activation-failed",
        Code::StdlibModelsUnavailable => "stdlib-models-unavailable",
        Code::BuiltinPolicyPackRejected => "builtin-policy-pack-rejected",
        Code::BuiltinPolicyRejected => "builtin-policy-rejected",
        Code::IdentifierTyposIncomplete => "identifier-typos-incomplete",
        Code::PackCatalogsIncomplete => "pack-catalogs-incomplete",
        Code::WorkspaceModelLoadFailed => "workspace-model-load-failed",
        Code::WorkspaceModelInert => "workspace-model-inert",
        Code::ApproximateStandardLibrary => "approximate-standard-library",
        Code::ApproximateDependencyArtifact => "approximate-dependency-artifact",
        Code::PolicyLoadFailed => "policy-load-failed",
        Code::PolicyParseFailed => "policy-parse-failed",
        Code::PolicyValidationFailed => "policy-validation-failed",
        Code::NotExecutableEndpoint => "not-executable-endpoint",
        Code::DuplicatePolicyId => "duplicate-policy-id",
        Code::DuplicateEndpointId => "duplicate-endpoint-id",
        Code::PolicyCountLimit => "policy-count-limit",
        Code::EndpointCountLimit => "endpoint-count-limit",
        Code::MatchDirectoryLimit => "match-directory-limit",
        Code::MatchDirectoryManifestMismatch => "match-directory-manifest-mismatch",
        Code::UnsupportedPolicySchemaVersion => "unsupported-policy-schema-version",
        Code::UnsupportedRqlSchemaVersion => "unsupported-rql-schema-version",
        Code::ConflictingRqlSchemaVersion => "conflicting-rql-schema-version",
        Code::ExplicitPolicySchemaVersionRequired => "explicit-policy-schema-version-required",
        Code::ExplicitRqlSchemaVersionRequired => "explicit-rql-schema-version-required",
    }
}

fn write_policy_diagnostic_code<W: Write>(
    output: &mut BoundedWriter<W>,
    value: &super::super::PolicyDiagnosticCode,
) -> Result<(), PolicyRenderError> {
    write!(output, "{}", value.stable_label()).map_err(map_io_error)
}

const fn suppression_match_state(value: PolicySuppressionMatchState) -> &'static str {
    match value {
        PolicySuppressionMatchState::StrongFinding => "strong finding",
        PolicySuppressionMatchState::CurrentFindingNotStrong => "current finding not strong",
        PolicySuppressionMatchState::FindingAbsent => "finding absent",
        PolicySuppressionMatchState::PolicyNotEvaluated => "policy not evaluated",
        PolicySuppressionMatchState::PolicyIncomplete => "policy incomplete",
    }
}

const fn suppression_orphan_state(value: PolicySuppressionOrphanState) -> &'static str {
    match value {
        PolicySuppressionOrphanState::Resolved => "resolved",
        PolicySuppressionOrphanState::Orphaned => "orphaned",
        PolicySuppressionOrphanState::PathNotAnalyzed => "path not analyzed",
        PolicySuppressionOrphanState::PathUnrecorded => "path unrecorded",
    }
}

const fn suppression_temporal_state(value: PolicySuppressionTemporalState) -> &'static str {
    match value {
        PolicySuppressionTemporalState::Current => "current",
        PolicySuppressionTemporalState::Expired => "expired",
    }
}

const fn suppression_policy_hash_state(value: PolicySuppressionPolicyHashState) -> &'static str {
    match value {
        PolicySuppressionPolicyHashState::Matching => "matching",
        PolicySuppressionPolicyHashState::Drifted => "drifted",
        PolicySuppressionPolicyHashState::Unknown => "unknown",
    }
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

const fn plural_suffix(count: usize) -> &'static str {
    plural_suffix_from_singularity(count == 1)
}

const fn plural_suffix_u64(count: u64) -> &'static str {
    plural_suffix_from_singularity(count == 1)
}

const fn plural_suffix_from_singularity(singular: bool) -> &'static str {
    if singular { "" } else { "s" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display_path::{TaintDisplayPath, TaintDisplayStep, TaintDisplayStepKind};
    use crate::test_support::cvss_assessment_provenance as cvss_provenance;
    use crate::{
        CvssAssessmentVariant, CvssBaseMetric, CvssEvidenceSetHash, CvssMetric, CvssUnscoredReason,
        CvssVersion, EvidenceRef, SourceScenarioSetHash, VulnerabilityIdentity, WitnessId,
        WitnessStep, WitnessStepKind,
    };
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;

    #[test]
    fn terminal_escape_is_visible_and_cannot_create_lines_or_ansi_sequences() {
        let rendered =
            escape_terminal_text("a\n\t\u{001B}[31m\u{007F}\u{0085}\u{202E}\u{2066}z").to_string();
        assert_eq!(
            rendered,
            r"a\u{A}\u{9}\u{1B}[31m\u{7F}\u{85}\u{202E}\u{2066}z"
        );
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\u{001B}'));
    }

    #[test]
    fn concise_witness_rows_are_bounded_ordered_and_terminal_safe() {
        let steps = (0..13)
            .map(|index| {
                let kind = match index {
                    0 => WitnessStepKind::Source,
                    1 => WitnessStepKind::Call,
                    _ => WitnessStepKind::Propagation,
                };
                let location = (index != 1).then(|| {
                    PolicySourceLocation::span(
                        WorkspaceRelativePath::new(format!("src/step{index}.rs")).unwrap(),
                        super::super::super::PolicyByteSpan::new(index, index + 1).unwrap(),
                        super::super::super::PolicyDisplayRegion::new(
                            index + 1,
                            index + 2,
                            index + 1,
                            index + 3,
                        )
                        .unwrap(),
                    )
                });
                let label = if index == 0 {
                    "source\nlabel\u{001B}".to_string()
                } else {
                    format!("step {index}")
                };
                WitnessStep::try_new(
                    kind,
                    location,
                    label,
                    vec![EvidenceRef::try_new("secret", format!("step-{index}")).unwrap()],
                )
                .unwrap()
            })
            .collect();
        let witness = BoundedWitness::try_new(
            WitnessId::try_new("test", "primary").unwrap(),
            steps,
            true,
            3,
        )
        .unwrap();
        let sink = PolicySourceLocation::span(
            WorkspaceRelativePath::new("src/sink.rs").unwrap(),
            super::super::super::PolicyByteSpan::new(40, 44).unwrap(),
            super::super::super::PolicyDisplayRegion::new(20, 4, 20, 8).unwrap(),
        );

        let mut rendered = BoundedWriter::new(Vec::new(), usize::MAX);
        write_concise_witness_rows(&mut rendered, &witness, Some((&sink, "eval\ncall"))).unwrap();
        let rendered = String::from_utf8(rendered.inner).unwrap();

        assert!(rendered.starts_with("    #   Kind         Location  Code / symbol\n"));
        assert!(
            rendered.contains("    1   source       src/step0.rs:1:2  source\\u{A}label\\u{1B}\n")
        );
        assert!(rendered.contains("    2   call         -  step 1\n"));
        assert!(rendered.contains("    11  propagation  src/step10.rs:11:12  step 10\n"));
        assert!(!rendered.contains("step 11\n"));
        assert!(rendered.contains("    14  sink         src/sink.rs:20:4  eval\\u{A}call\n"));
        assert!(rendered.contains(
            "    at least 5 witness steps omitted; use --verbose for retained evidence\n"
        ));
        assert!(!rendered.contains("test:primary"));
        assert!(!rendered.contains("secret:"));
        assert!(!rendered.contains('\u{001B}'));

        let mut bounded = BoundedWriter::new(Vec::new(), 20);
        assert!(matches!(
            write_concise_witness_rows(&mut bounded, &witness, Some((&sink, "eval"))),
            Err(PolicyRenderError::SerializedReportLimit {
                max_serialized_bytes: 20
            })
        ));
    }

    #[test]
    fn admitted_pattern_note_names_the_import_the_route_and_what_is_missing() {
        let note = |chain: &[&str], truncated: bool, complete: bool| {
            let chain = chain
                .iter()
                .map(|part| (*part).to_owned())
                .collect::<Vec<_>>();
            let mut rendered = Vec::new();
            write_admitted_pattern_note(
                &mut rendered,
                &AdmittedPatternRoute {
                    constructor: "poem.web.query.Query",
                    import_chain: &chain,
                    import_chain_truncated: truncated,
                    import_route_complete: complete,
                    position: 0,
                },
            )
            .unwrap();
            String::from_utf8(rendered).unwrap()
        };
        // The route is the declaration itself: no re-export is claimed.
        assert_eq!(
            note(
                &["poem.web.query.Query", "poem.web.query.Query"],
                false,
                true
            ),
            " (admitted via poem.web.query.Query field 0 (poem.web.query.Query))"
        );
        assert_eq!(
            note(
                &["Query", "poem.web.Query", "poem.web.query.Query"],
                false,
                true
            ),
            " (admitted via Query field 0 (poem.web.query.Query, re-exported as poem.web.Query))"
        );
        // The import the file wrote and the resolved route are shown apart: the
        // local hop is not the re-export.
        assert_eq!(
            note(
                &[
                    "PoemQuery",
                    "crate::web::PoemQuery",
                    "poem.web.Query",
                    "poem.web.query.Query"
                ],
                false,
                false
            ),
            " (admitted via PoemQuery imported as crate::web::PoemQuery field 0 \
             (poem.web.query.Query, re-exported as poem.web.Query)) [import route incomplete]"
        );
        // Shortened and incomplete are separate facts.
        let shortened = note(&["Q", "poem.web.query.Query"], true, true);
        assert!(
            shortened.ends_with(" [import route shortened]"),
            "{shortened}"
        );
        let incomplete = note(&["Q", "poem.web.query.Query"], false, false);
        assert!(
            incomplete.ends_with(" [import route incomplete]"),
            "{incomplete}"
        );
        assert!(!incomplete.contains("shortened"));
    }

    #[test]
    fn concise_display_path_is_contiguous_terminal_safe_and_output_bounded() {
        let location = |path: &str, line: u64| {
            PolicySourceLocation::span(
                WorkspaceRelativePath::new(path).unwrap(),
                super::super::super::PolicyByteSpan::new(line, line + 1).unwrap(),
                super::super::super::PolicyDisplayRegion::new(line, 1, line, 2).unwrap(),
            )
        };
        let path = TaintDisplayPath::for_test(
            vec![
                TaintDisplayStep::new(
                    TaintDisplayStepKind::Source,
                    location("src/source.rs", 1),
                    "source\u{001B}[31m",
                ),
                TaintDisplayStep::new(
                    TaintDisplayStepKind::Call,
                    location("src/relay.rs", 2),
                    "relay()",
                ),
                TaintDisplayStep::new(
                    TaintDisplayStepKind::Sink,
                    location("src/sink.rs", 3),
                    "sink()",
                ),
            ],
            true,
            2,
        );

        let mut rendered = BoundedWriter::new(Vec::new(), usize::MAX);
        write_concise_display_path(&mut rendered, &path).unwrap();
        let rendered = String::from_utf8(rendered.inner).unwrap();
        assert_eq!(
            rendered,
            concat!(
                "    #   Kind         Location  Code / symbol\n",
                "    1   source       src/source.rs:1:1  source\\u{1B}[31m\n",
                "    2   call         src/relay.rs:2:1  relay()\n",
                "    3   sink         src/sink.rs:3:1  sink()\n",
                "    2 meaningful display stages omitted; use --verbose for retained evidence\n",
                "    canonical path is incomplete; use --verbose for retained evidence\n",
            )
        );
        assert!(!rendered.contains('\u{001B}'));

        let mut bounded = BoundedWriter::new(Vec::new(), 20);
        assert!(matches!(
            write_concise_display_path(&mut bounded, &path),
            Err(PolicyRenderError::SerializedReportLimit {
                max_serialized_bytes: 20
            })
        ));
    }

    #[test]
    fn concise_alternate_paths_distinguish_exact_and_lower_bound_counts() {
        let mut exact = BoundedWriter::new(Vec::new(), usize::MAX);
        write_concise_alternate_paths(&mut exact, 2, false, 0).unwrap();
        assert_eq!(
            String::from_utf8(exact.inner).unwrap(),
            "    2 alternate paths omitted; use --verbose for retained evidence\n"
        );

        let mut truncated = BoundedWriter::new(Vec::new(), usize::MAX);
        write_concise_alternate_paths(&mut truncated, 1, true, 3).unwrap();
        assert_eq!(
            String::from_utf8(truncated.inner).unwrap(),
            "    at least 4 alternate paths omitted; use --verbose for retained evidence\n"
        );
    }

    #[test]
    fn structured_cvss_details_preserve_scored_and_unscored_evidence() {
        let metrics = [
            CvssBaseMetric::Av,
            CvssBaseMetric::Ac,
            CvssBaseMetric::At,
            CvssBaseMetric::Pr,
            CvssBaseMetric::Ui,
            CvssBaseMetric::Vc,
            CvssBaseMetric::Vi,
            CvssBaseMetric::Va,
            CvssBaseMetric::Sc,
            CvssBaseMetric::Si,
            CvssBaseMetric::Sa,
        ]
        .into_iter()
        .enumerate()
        .map(|(index, metric)| {
            crate::test_support::cvss_test_metric_evidence(
                metric,
                u8::try_from(index + 1).unwrap(),
                "human",
            )
        })
        .collect();
        let vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H";
        let component = CvssComponentResult::try_new(
            CvssNomenclature::B,
            vector.to_string(),
            10.0,
            CvssSeverity::Critical,
        )
        .unwrap();
        let scored = CvssAssessment::scored(
            CvssVersion::V4_0,
            CvssNomenclature::B,
            vector.to_string(),
            vec![component],
            metrics,
            cvss_provenance(),
        )
        .unwrap();
        let scored = CvssAssessmentVariant::try_new(
            VulnerabilityIdentity::from_bytes([1; 32]),
            Vec::new(),
            false,
            0,
            SourceScenarioSetHash::from_bytes([2; 32]),
            Vec::new(),
            false,
            scored,
        )
        .unwrap();
        let mut rendered = BoundedWriter::new(Vec::new(), usize::MAX);
        write_cvss_variant_detail(&mut rendered, &scored).unwrap();
        let rendered = String::from_utf8(rendered.inner).unwrap();
        assert!(rendered.contains("    scored assessment: CVSS 4.0 B\n"));
        assert!(rendered.contains(&format!("      vector: {vector}\n")));
        assert_eq!(rendered.matches("      metric: ").count(), 11);
        assert!(rendered.contains(" (policy_assertion, vulnerable_system; hash "));
        assert!(rendered.contains("        rationale: Verified policy assertion\n"));
        assert!(rendered.contains("        evidence: human:"));
        assert!(rendered.contains("        assumption: Deployment matches the policy model\n"));
        assert!(rendered.contains("        assessor or tool: bifrost-policy\n"));
        assert!(rendered.contains("      reducer: bifrost.cvss-v4\n"));
        assert!(rendered.contains("      overlay scope: all findings\n"));
        assert!(!rendered.contains("detail: {"));

        let unscored = CvssAssessment::unscored(
            CvssVersion::V4_0,
            Vec::new(),
            vec![CvssBaseMetric::Av],
            vec![
                CvssUnscoredReason::MissingBaseEvidence,
                CvssUnscoredReason::conflicting_metric_evidence(
                    CvssMetric::Base {
                        metric: CvssBaseMetric::Av,
                    },
                    CvssEvidenceSetHash::from_bytes([3; 32]),
                    vec![EvidenceRef::try_new("human", "conflict").unwrap()],
                    false,
                    0,
                )
                .unwrap(),
            ],
            cvss_provenance(),
        )
        .unwrap();
        let unscored = CvssAssessmentVariant::try_new(
            VulnerabilityIdentity::from_bytes([4; 32]),
            Vec::new(),
            false,
            0,
            SourceScenarioSetHash::from_bytes([5; 32]),
            Vec::new(),
            false,
            unscored,
        )
        .unwrap();
        let mut rendered = BoundedWriter::new(Vec::new(), usize::MAX);
        write_cvss_variant_detail(&mut rendered, &unscored).unwrap();
        let rendered = String::from_utf8(rendered.inner).unwrap();
        assert!(rendered.contains("    unscored assessment: CVSS 4.0\n"));
        assert!(rendered.contains("      missing base metric: AV\n"));
        assert!(rendered.contains("      unscored reason: missing base evidence\n"));
        assert!(rendered.contains("      unscored reason: conflicting AV evidence (set "));
        assert!(rendered.contains("        conflicting evidence: human:conflict\n"));
        assert!(rendered.contains("      reducer: bifrost.cvss-v4\n"));
        assert!(!rendered.contains("detail: {"));
    }

    #[test]
    fn missing_named_cvss_component_is_a_render_error_not_a_panic() {
        assert!(matches!(
            named_cvss_component(&[], CvssNomenclature::B),
            Err(PolicyRenderError::InvalidCanonicalReport { .. })
        ));
    }
}

#[cfg(test)]
#[path = "human_report_evidence.rs"]
mod human_report_evidence;
