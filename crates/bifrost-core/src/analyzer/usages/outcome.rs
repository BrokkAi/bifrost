use crate::analyzer::derivation_cause::DerivationExecutionCause;
use crate::analyzer::usages::model::{
    FuzzyResult, UsageAnalysisDiagnostic, UsageHit, UsageHitSurface,
};
use crate::analyzer::{CodeUnit, ProjectFile};
use std::collections::BTreeSet;

#[derive(Debug, Clone)]
pub enum GraphUsageOutcome {
    Resolved(FuzzyResult),
    ResolvedWithAdvisories {
        result: FuzzyResult,
        advisories: Vec<UsageAnalysisDiagnostic>,
    },
    /// Post-admission coverage, including canonical identities for finder consumers.
    SourceIncomplete {
        result: FuzzyResult,
        unavailable_sources: Vec<ProjectFile>,
    },
    FallbackSafe(UsageAnalysisDiagnostic),
    #[allow(dead_code)]
    TerminalFailure(UsageAnalysisDiagnostic),
}

impl GraphUsageOutcome {
    pub fn resolved_with_advisories(
        result: FuzzyResult,
        advisories: Vec<UsageAnalysisDiagnostic>,
    ) -> Self {
        if advisories.is_empty() {
            Self::Resolved(result)
        } else {
            Self::ResolvedWithAdvisories { result, advisories }
        }
    }

    /// Attach acquisition failures without losing prior diagnostics or cancellation.
    /// `target` owns capped sample hits when the result exceeded its callsite cap.
    pub fn source_incomplete(
        target: &CodeUnit,
        result: FuzzyResult,
        source_failures: Vec<SourceAcquisitionFailure>,
    ) -> Self {
        if source_failures.is_empty() {
            return Self::Resolved(result);
        }
        let mut unavailable_sources: Vec<_> = source_failures
            .iter()
            .map(|failure| failure.file.clone())
            .collect();
        unavailable_sources.sort();
        unavailable_sources.dedup();
        let diagnostics = source_failures
            .into_iter()
            .map(|failure| UsageAnalysisDiagnostic {
                callsite_cap: None,
                fq_name: target.fq_name().to_string(),
                strategy: "source_acquisition".into(),
                reason_kind: "post_admission_source_unavailable".into(),
                reason: format!(
                    "post-admission source acquisition failed for {:?}: {}",
                    failure.file, failure.detail
                ),
                execution_cause: Some(DerivationExecutionCause::Provider),
            })
            .collect();
        Self::SourceIncomplete {
            result: append_incomplete_diagnostics(target, result, diagnostics),
            unavailable_sources,
        }
    }

    /// Add semantic coverage evidence without discarding proven hits, source
    /// failures, advisories, cancellation or an existing callsite cap.
    pub fn with_incomplete_diagnostic(
        self,
        target: &CodeUnit,
        diagnostic: UsageAnalysisDiagnostic,
    ) -> Self {
        match self {
            Self::Resolved(result) => Self::Resolved(append_incomplete_diagnostics(
                target,
                result,
                vec![diagnostic],
            )),
            Self::ResolvedWithAdvisories { result, advisories } => Self::ResolvedWithAdvisories {
                result: append_incomplete_diagnostics(target, result, vec![diagnostic]),
                advisories,
            },
            Self::SourceIncomplete {
                result,
                unavailable_sources,
            } => Self::SourceIncomplete {
                result: append_incomplete_diagnostics(target, result, vec![diagnostic]),
                unavailable_sources,
            },
            outcome @ (Self::FallbackSafe(_) | Self::TerminalFailure(_)) => outcome,
        }
    }

    pub fn fallback_safe(
        fq_name: impl Into<String>,
        reason: GraphFailureReason,
        strategy: &'static str,
    ) -> Self {
        Self::FallbackSafe(usage_diagnostic(fq_name, reason, strategy))
    }

    pub fn terminal_failure(
        fq_name: impl Into<String>,
        reason: GraphFailureReason,
        strategy: &'static str,
    ) -> Self {
        Self::TerminalFailure(usage_diagnostic(fq_name, reason, strategy))
    }

    pub fn into_fuzzy_result(self) -> FuzzyResult {
        self.into_result_and_advisories().0
    }

    pub fn into_result_and_advisories(self) -> (FuzzyResult, Vec<UsageAnalysisDiagnostic>) {
        match self {
            GraphUsageOutcome::Resolved(result)
            | GraphUsageOutcome::SourceIncomplete { result, .. } => (result, Vec::new()),
            GraphUsageOutcome::ResolvedWithAdvisories { result, advisories } => {
                (result, advisories)
            }
            GraphUsageOutcome::FallbackSafe(diagnostic)
            | GraphUsageOutcome::TerminalFailure(diagnostic) => (
                FuzzyResult::Failure {
                    fq_name: diagnostic.fq_name,
                    reason_kind: diagnostic.reason_kind,
                    reason: diagnostic.reason,
                },
                Vec::new(),
            ),
        }
    }
}

/// Add coverage diagnostics, preserving existing incomplete evidence and cap samples.
/// Cancellation remains terminal; its source identities live on GraphUsageOutcome.
fn append_incomplete_diagnostics(
    target: &CodeUnit,
    result: FuzzyResult,
    mut extra: Vec<UsageAnalysisDiagnostic>,
) -> FuzzyResult {
    let (hits_by_overload, unproven_by_overload, unproven_total_by_overload) = match result {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
        } => (
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
        ),
        FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
            mut diagnostics,
        } => {
            diagnostics.append(&mut extra);
            extra = diagnostics;
            (
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
            )
        }
        FuzzyResult::TooManyCallsites {
            short_name,
            total_callsites,
            limit,
            sample_hits,
        } => {
            extra.push(too_many_callsites_diagnostic(
                target,
                &short_name,
                total_callsites,
                limit,
            ));
            (
                [(target.clone(), sample_hits)].into_iter().collect(),
                Default::default(),
                Default::default(),
            )
        }
        FuzzyResult::Failure {
            fq_name,
            reason_kind,
            reason,
        } => {
            if reason_kind == "cancelled" {
                return FuzzyResult::Failure {
                    fq_name,
                    reason_kind,
                    reason,
                };
            }
            extra.push(UsageAnalysisDiagnostic {
                callsite_cap: None,
                fq_name,
                strategy: "graph".into(),
                reason_kind,
                reason,
                execution_cause: Some(DerivationExecutionCause::Provider),
            });
            (Default::default(), Default::default(), Default::default())
        }
    };
    FuzzyResult::Incomplete {
        hits_by_overload,
        unproven_by_overload,
        unproven_total_by_overload,
        diagnostics: extra,
    }
}

fn too_many_callsites_diagnostic(
    target: &CodeUnit,
    short_name: &str,
    total: usize,
    limit: usize,
) -> UsageAnalysisDiagnostic {
    UsageAnalysisDiagnostic::too_many_callsites(
        target.fq_name().to_string(),
        short_name,
        total,
        limit,
    )
}

fn usage_diagnostic(
    fq_name: impl Into<String>,
    reason: GraphFailureReason,
    strategy: &'static str,
) -> UsageAnalysisDiagnostic {
    reason.diagnostic(fq_name, strategy)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphFailureReason {
    UnsupportedTargetLanguage(&'static str),
    MissingAnalyzerCapability(&'static str),
    UnavailableCanonicalFacts(&'static str),
    Cancelled(&'static str),
    UnsupportedTargetShape(&'static str),
    NoGraphSeed(&'static str),
}

impl GraphFailureReason {
    /// This reason as a standalone diagnostic, for the per-candidate scans that
    /// hand their declination to [`union_candidate_usages`] instead of
    /// returning a [`GraphUsageOutcome`] of their own.
    pub fn diagnostic(
        self,
        fq_name: impl Into<String>,
        strategy: &'static str,
    ) -> UsageAnalysisDiagnostic {
        UsageAnalysisDiagnostic {
            callsite_cap: None,
            fq_name: fq_name.into(),
            strategy: strategy.to_string(),
            reason_kind: self.kind().to_string(),
            reason: self.message(strategy),
            execution_cause: Some(match self {
                GraphFailureReason::Cancelled(_) => DerivationExecutionCause::Cancelled,
                _ => DerivationExecutionCause::Provider,
            }),
        }
    }

    fn kind(self) -> &'static str {
        match self {
            GraphFailureReason::UnsupportedTargetLanguage(_) => "unsupported_target_language",
            GraphFailureReason::MissingAnalyzerCapability(_) => "missing_analyzer_capability",
            GraphFailureReason::UnavailableCanonicalFacts(_) => "unavailable_canonical_facts",
            GraphFailureReason::Cancelled(_) => "cancelled",
            GraphFailureReason::UnsupportedTargetShape(_) => "unsupported_target_shape",
            GraphFailureReason::NoGraphSeed(_) => "no_graph_seed",
        }
    }

    fn message(self, strategy: &'static str) -> String {
        let detail = match self {
            GraphFailureReason::UnsupportedTargetLanguage(message)
            | GraphFailureReason::MissingAnalyzerCapability(message)
            | GraphFailureReason::UnavailableCanonicalFacts(message)
            | GraphFailureReason::Cancelled(message)
            | GraphFailureReason::UnsupportedTargetShape(message)
            | GraphFailureReason::NoGraphSeed(message) => message,
        };
        format!("{strategy}: {detail}")
    }
}

/// What one candidate declaration of a usage query's target group accounts for:
/// the sites its scan proved, and the sites it could only suspect.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceAcquisitionFailure {
    pub file: ProjectFile,
    pub detail: String,
}

impl SourceAcquisitionFailure {
    /// A candidate file this request could not read or parse. The failure is
    /// operational, so constructing it marks the current capture execution
    /// dependent (see [`record_operational_source_omission`]).
    pub fn operational(file: ProjectFile, detail: impl Into<String>) -> Self {
        record_operational_source_omission();
        Self {
            file,
            detail: detail.into(),
        }
    }
}

/// Mark the current capture and policy evaluation execution dependent because
/// a reverse-usage candidate file was omitted by a read or parse failure
/// (#17971). The incomplete answer must not be retained as content and
/// outlive the failure. A request that folds in an omission recorded under
/// another capture calls this again.
pub fn record_operational_source_omission() {
    let verdict = crate::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
        crate::analyzer::reuse_verdict::ExecutionCause::Other,
    );
    // dual-write: verdict
    crate::analyzer::carried_context::mark_execution_dependent();
    crate::analyzer::carried_context::join_evaluation_verdict(verdict);
}

#[derive(Debug, Default)]
pub struct CandidateUsageHits {
    pub hits: BTreeSet<UsageHit>,
    pub unproven_hits: BTreeSet<UsageHit>,
    /// Sorted, deduplicated post-admission failures, including scans with no hits.
    pub source_failures: Vec<SourceAcquisitionFailure>,
}

impl CandidateUsageHits {
    pub fn record_source_failure(&mut self, file: ProjectFile, detail: impl Into<String>) {
        let failure = SourceAcquisitionFailure {
            file,
            detail: detail.into(),
        };
        if let Err(index) = self.source_failures.binary_search(&failure) {
            self.source_failures.insert(index, failure);
        }
    }

    pub fn has_source_failures(&self) -> bool {
        !self.source_failures.is_empty()
    }

    pub fn unavailable_source_files(&self) -> Vec<ProjectFile> {
        self.source_failures
            .iter()
            .map(|failure| failure.file.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// Assemble independently scanned declaration buckets without discarding positives
/// when another declaration fails. A capped input proves the union exceeds the
/// limit; its reported total is the largest available lower bound.
pub fn assemble_overload_usages(
    contributions: impl IntoIterator<Item = (CodeUnit, GraphUsageOutcome)>,
    max_usages: usize,
) -> GraphUsageOutcome {
    let mut contributions = contributions.into_iter();
    let Some(first_contribution) = contributions.next() else {
        return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
    };
    let Some(second_contribution) = contributions.next() else {
        return first_contribution.1;
    };
    let mut hits = crate::hash::HashMap::default();
    let mut unproven = crate::hash::HashMap::default();
    let mut totals = crate::hash::HashMap::default();
    let mut diagnostics = Vec::new();
    let mut advisories = Vec::new();
    let mut unavailable = Vec::new();
    let mut sites = BTreeSet::new();
    let mut capped_total = 0;
    let mut successful = false;
    let mut first = None;
    let mut first_failure = None;
    for (target, outcome) in std::iter::once(first_contribution)
        .chain(std::iter::once(second_contribution))
        .chain(contributions)
    {
        first.get_or_insert_with(|| target.clone());
        let outcome = match outcome {
            GraphUsageOutcome::SourceIncomplete {
                result,
                unavailable_sources,
            } => {
                unavailable.extend(unavailable_sources);
                GraphUsageOutcome::Resolved(result)
            }
            other => other,
        };
        let result = match outcome {
            GraphUsageOutcome::Resolved(result) => result,
            GraphUsageOutcome::ResolvedWithAdvisories {
                result,
                advisories: extra,
            } => {
                advisories.extend(extra);
                result
            }
            GraphUsageOutcome::FallbackSafe(mut diagnostic)
            | GraphUsageOutcome::TerminalFailure(mut diagnostic) => {
                diagnostic.reason = format!(
                    "{}: {}",
                    target.declaration_id().as_str(),
                    diagnostic.reason
                );
                first_failure.get_or_insert_with(|| diagnostic.clone());
                diagnostics.push(diagnostic);
                continue;
            }
            GraphUsageOutcome::SourceIncomplete { .. } => unreachable!(),
        };
        let result = match result {
            FuzzyResult::Incomplete {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
                diagnostics: extra,
            } => {
                diagnostics.extend(extra);
                FuzzyResult::Success {
                    hits_by_overload,
                    unproven_by_overload,
                    unproven_total_by_overload,
                }
            }
            other => other,
        };
        match result {
            FuzzyResult::Failure {
                fq_name,
                reason_kind,
                reason,
            } => {
                let diagnostic = UsageAnalysisDiagnostic {
                    callsite_cap: None,
                    fq_name,
                    reason_kind,
                    reason: format!("{}: {}", target.declaration_id().as_str(), reason),
                    strategy: "overload_assembly".into(),
                    execution_cause: Some(DerivationExecutionCause::Provider),
                };
                first_failure.get_or_insert_with(|| diagnostic.clone());
                diagnostics.push(diagnostic);
            }
            FuzzyResult::TooManyCallsites {
                total_callsites,
                sample_hits,
                ..
            } => {
                successful = true;
                capped_total = capped_total.max(total_callsites);
                sites.extend(
                    sample_hits
                        .iter()
                        .filter(|hit| hit.kind.included_in(UsageHitSurface::ExternalUsages))
                        .cloned(),
                );
                hits.entry(target)
                    .or_insert_with(BTreeSet::new)
                    .extend(sample_hits);
            }
            FuzzyResult::Success {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
            }
            | FuzzyResult::Incomplete {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
                diagnostics: _,
            } => {
                // Diagnostics are extracted below before this match.
                successful = true;
                for (key, value) in hits_by_overload {
                    sites.extend(
                        value
                            .iter()
                            .filter(|hit| hit.kind.included_in(UsageHitSurface::ExternalUsages))
                            .cloned(),
                    );
                    hits.insert(key, value);
                }
                unproven.extend(unproven_by_overload);
                totals.extend(unproven_total_by_overload);
            }
        }
    }
    let Some(primary) = first else {
        return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
    };
    unavailable.sort();
    unavailable.dedup();
    if !successful {
        let failure = first_failure.expect("nonempty contributions failed");
        if unavailable.is_empty() {
            return GraphUsageOutcome::FallbackSafe(failure);
        }
        return GraphUsageOutcome::SourceIncomplete {
            result: FuzzyResult::Failure {
                fq_name: failure.fq_name,
                reason_kind: failure.reason_kind,
                reason: failure.reason,
            },
            unavailable_sources: unavailable,
        };
    }
    let result = if capped_total > max_usages || sites.len() > max_usages {
        let total = capped_total.max(sites.len());
        let short_name = primary.short_name().to_string();
        diagnostics.push(too_many_callsites_diagnostic(
            &primary,
            &short_name,
            total,
            max_usages,
        ));
        let bounded: BTreeSet<_> = sites.iter().take(max_usages).cloned().collect();
        for overload_hits in hits.values_mut() {
            overload_hits.retain(|hit| {
                !hit.kind.included_in(UsageHitSurface::ExternalUsages) || bounded.contains(hit)
            });
        }
        FuzzyResult::Incomplete {
            hits_by_overload: hits,
            unproven_by_overload: unproven,
            unproven_total_by_overload: totals,
            diagnostics,
        }
    } else if diagnostics.is_empty() {
        FuzzyResult::Success {
            hits_by_overload: hits,
            unproven_by_overload: unproven,
            unproven_total_by_overload: totals,
        }
    } else {
        FuzzyResult::Incomplete {
            hits_by_overload: hits,
            unproven_by_overload: unproven,
            unproven_total_by_overload: totals,
            diagnostics,
        }
    };
    if !unavailable.is_empty() {
        GraphUsageOutcome::SourceIncomplete {
            result: if advisories.is_empty() {
                result
            } else {
                append_incomplete_diagnostics(&primary, result, advisories)
            },
            unavailable_sources: unavailable,
        }
    } else {
        GraphUsageOutcome::resolved_with_advisories(result, advisories)
    }
}

/// Answer a grouped usage query by scanning each declaration independently and
/// assembling the per-declaration outcomes. Once the scan scope is cancelled no
/// further declaration is scanned; each skipped declaration contributes a
/// cancellation failure, so the assembled answer is never complete.
pub fn find_overload_usages_per_target(
    overloads: &[CodeUnit],
    scan_scope: &crate::analyzer::usages::scan_scope::UsageScanScope<'_>,
    max_usages: usize,
    mut find_one: impl FnMut(&CodeUnit) -> GraphUsageOutcome,
) -> GraphUsageOutcome {
    assemble_overload_usages(
        overloads.iter().map(|target| {
            let outcome = if scan_scope.is_cancelled() {
                GraphUsageOutcome::terminal_failure(
                    target.fq_name(),
                    GraphFailureReason::Cancelled("cancelled before this declaration was scanned"),
                    "overload_assembly",
                )
            } else {
                find_one(target)
            };
            (target.clone(), outcome)
        }),
        max_usages,
    )
}

/// Resolve one usage query across every candidate declaration in `overloads`.
///
/// Forward resolution legitimately hands a usage query a whole group of
/// declarations one reference can name: four vendored copies of the same
/// bootstrap class, a module shipped under both `dist/` and `src/`, the same
/// item declared by two copies of a module. Each copy sees a different part of
/// the answer, so scanning only the first one (#1779) reports whatever that copy
/// proves and drops every site its siblings own -- which candidate sorts first
/// then decides whether a real call site is reported at all.
///
/// `scan` visits every candidate so later acquisition failures cannot be hidden
/// by an earlier cap. Returned hits are bounded by the requested cap.
/// `Err` is that candidate declining to answer
/// (no graph seed, wrong language, no analyzer): the group's answer is a
/// fallback-safe diagnostic only when *every* candidate declines, because one
/// candidate's declination must not discard the sites another proved.
/// Post-admission acquisition failures MUST be returned in `Ok` contributions,
/// even with no hits; `Err` is reserved for pre-acquisition declines/cancellation.
pub fn union_candidate_usages(
    overloads: &[CodeUnit],
    max_usages: usize,
    scan: impl FnMut(&CodeUnit) -> Result<CandidateUsageHits, UsageAnalysisDiagnostic>,
) -> GraphUsageOutcome {
    union_candidate_usages_with_limit(
        overloads,
        max_usages,
        FuzzyResult::MAX_UNPROVEN_HITS_PER_SYMBOL,
        scan,
    )
}

pub fn union_candidate_usages_with_limit(
    overloads: &[CodeUnit],
    max_usages: usize,
    max_unproven: usize,
    mut scan: impl FnMut(&CodeUnit) -> Result<CandidateUsageHits, UsageAnalysisDiagnostic>,
) -> GraphUsageOutcome {
    let Some(primary) = overloads.first() else {
        return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
    };

    let mut hits: BTreeSet<UsageHit> = BTreeSet::new();
    let mut unproven_hits: BTreeSet<UsageHit> = BTreeSet::new();
    let mut declined: Option<UsageAnalysisDiagnostic> = None;
    let mut scanned_any = false;
    let mut source_failures = Vec::new();
    let mut cancelled = None;
    let mut external_hit_count = 0;
    for candidate in overloads {
        match scan(candidate) {
            Ok(candidate_hits) => {
                scanned_any = true;
                source_failures.extend(candidate_hits.source_failures);
                // `UsageHit` keys on the site -- file, byte range, enclosing
                // declaration -- so a site two candidates both see collapses to
                // one entry here, carrying the classification of whichever
                // candidate recorded it first.
                for hit in candidate_hits.hits {
                    let external = hit.kind.included_in(UsageHitSurface::ExternalUsages);
                    if hits.insert(hit) && external {
                        external_hit_count += 1;
                    }
                }
                unproven_hits.extend(candidate_hits.unproven_hits);
            }
            Err(diagnostic) => {
                if diagnostic.reason_kind == "cancelled" {
                    cancelled = Some(diagnostic.clone());
                }
                declined.get_or_insert(diagnostic);
            }
        }
    }

    source_failures.sort();
    source_failures.dedup();
    if let Some(diagnostic) = cancelled {
        return GraphUsageOutcome::source_incomplete(
            primary,
            FuzzyResult::Failure {
                fq_name: diagnostic.fq_name,
                reason_kind: diagnostic.reason_kind,
                reason: diagnostic.reason,
            },
            source_failures,
        );
    }

    if !scanned_any {
        return GraphUsageOutcome::FallbackSafe(
            declined.expect("every candidate of a non-empty group declined with a diagnostic"),
        );
    }

    // A site one candidate proved is proven for the group, whatever a sibling
    // candidate could only suspect about it. Hit equality ignores `proof`, so
    // the same site can arrive on both channels; the proven reading wins and
    // the site is reported once.
    unproven_hits.retain(|hit| !hits.contains(hit));

    if external_hit_count > max_usages {
        return GraphUsageOutcome::source_incomplete(
            primary,
            FuzzyResult::TooManyCallsites {
                short_name: primary.short_name().to_string(),
                total_callsites: external_hit_count,
                limit: max_usages,
                sample_hits: hits.into_iter().take(max_usages).collect(),
            },
            source_failures,
        );
    }
    GraphUsageOutcome::source_incomplete(
        primary,
        FuzzyResult::success_with_unproven_limit(
            primary.clone(),
            hits,
            unproven_hits,
            max_unproven,
        ),
        source_failures,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::ProjectFile;
    use crate::analyzer::model::CodeUnitType;
    use crate::analyzer::usages::model::UsageHit;
    use brokk_bifrost_test_macros::hardwon;

    fn unit(name: &str) -> CodeUnit {
        CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), format!("{name}.rs")),
            CodeUnitType::Function,
            "pkg",
            name,
        )
    }

    fn hit(site: usize, enclosing: &CodeUnit) -> UsageHit {
        UsageHit::new(
            enclosing.source().clone(),
            1,
            site,
            site + 1,
            enclosing.clone(),
            1.0,
            "call",
        )
    }

    #[test]
    #[hardwon("#18162: cancellation between overload scans dropped the rest and looked complete")]
    fn per_target_driver_reports_overloads_skipped_by_cancellation() {
        let a = unit("a");
        let b = unit("b");
        let caller = unit("caller");
        let files = crate::hash::HashSet::default();
        let token = crate::cancellation::CancellationToken::new();
        let scope =
            crate::analyzer::usages::scan_scope::UsageScanScope::with_cancellation(&files, &token);
        let outcome = find_overload_usages_per_target(&[a.clone(), b.clone()], &scope, 10, |t| {
            token.cancel();
            GraphUsageOutcome::Resolved(FuzzyResult::success(
                t.clone(),
                BTreeSet::from([hit(0, &caller)]),
            ))
        });
        let FuzzyResult::Incomplete {
            hits_by_overload,
            diagnostics,
            ..
        } = outcome.into_fuzzy_result()
        else {
            panic!("a skipped overload must make the answer incomplete")
        };
        assert_eq!(hits_by_overload[&a].len(), 1);
        assert!(!hits_by_overload.contains_key(&b));
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "cancelled"
                    && d.reason.contains(b.declaration_id().as_str())),
            "{diagnostics:?}"
        );
        let single = find_overload_usages_per_target(std::slice::from_ref(&a), &scope, 10, |_| {
            unreachable!("cancelled before the scan")
        });
        assert!(
            matches!(single, GraphUsageOutcome::TerminalFailure(_)),
            "{single:?}"
        );
    }

    #[test]
    #[hardwon("#18128: per-overload assembly must preserve positives and count external sites")]
    fn overload_assembly_preserves_partial_results_and_external_cap() {
        let a = unit("a");
        let b = unit("b");
        let caller = unit("caller");
        let failure = GraphUsageOutcome::fallback_safe(
            b.fq_name(),
            GraphFailureReason::NoGraphSeed("unavailable"),
            "test",
        );
        let result = assemble_overload_usages(
            [
                (
                    a.clone(),
                    GraphUsageOutcome::Resolved(FuzzyResult::success(
                        a.clone(),
                        BTreeSet::from([hit(0, &caller)]),
                    )),
                ),
                (b.clone(), failure),
            ],
            2,
        )
        .into_fuzzy_result();
        let FuzzyResult::Incomplete {
            hits_by_overload,
            diagnostics,
            ..
        } = result
        else {
            panic!("expected partial answer")
        };
        assert_eq!(hits_by_overload[&a].len(), 1);
        assert!(diagnostics[0].reason.contains(b.declaration_id().as_str()));
        let samples = BTreeSet::from([
            hit(0, &caller),
            hit(1, &caller).into_self_receiver(),
            hit(2, &caller).into_self_receiver(),
        ]);
        let failure = GraphUsageOutcome::fallback_safe(
            b.fq_name(),
            GraphFailureReason::NoGraphSeed("unavailable"),
            "test",
        );
        let outcome = assemble_overload_usages(
            [
                (
                    a.clone(),
                    GraphUsageOutcome::Resolved(FuzzyResult::TooManyCallsites {
                        short_name: "a".into(),
                        total_callsites: 2,
                        limit: 1,
                        sample_hits: samples,
                    }),
                ),
                (b.clone(), failure),
            ],
            1,
        );
        let FuzzyResult::Incomplete {
            hits_by_overload,
            diagnostics,
            ..
        } = outcome.into_fuzzy_result()
        else {
            panic!("expected incomplete capped answer")
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason.contains(b.declaration_id().as_str()))
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "too_many_callsites")
        );
        // One external site (the limit) plus every observed same-owner site.
        assert_eq!(hits_by_overload[&a].len(), 3);

        // A source-incomplete contribution can carry no diagnostics of its own.
        let partial = GraphUsageOutcome::SourceIncomplete {
            result: FuzzyResult::success(
                b.clone(),
                BTreeSet::from([hit(2, &caller), hit(3, &caller).into_self_receiver()]),
            ),
            unavailable_sources: vec![b.source().clone()],
        };
        let capped = GraphUsageOutcome::Resolved(FuzzyResult::TooManyCallsites {
            short_name: "a".into(),
            total_callsites: 2,
            limit: 1,
            sample_hits: BTreeSet::from([hit(0, &caller)]),
        });
        let GraphUsageOutcome::SourceIncomplete {
            result:
                FuzzyResult::Incomplete {
                    hits_by_overload,
                    diagnostics,
                    ..
                },
            unavailable_sources,
        } = assemble_overload_usages([(a.clone(), capped), (b.clone(), partial)], 1)
        else {
            panic!("expected capped source-incomplete answer")
        };
        assert_eq!(unavailable_sources, vec![b.source().clone()]);
        assert_eq!(hits_by_overload[&a], BTreeSet::from([hit(0, &caller)]));
        assert_eq!(
            hits_by_overload[&b],
            BTreeSet::from([hit(3, &caller).into_self_receiver()])
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "too_many_callsites")
        );
    }

    #[test]
    #[hardwon("#18128: capped overload answers preserve individual samples and external sites")]
    fn overload_assembly_preserves_capped_attribution_and_single_answers() {
        let a = unit("a");
        let b = unit("b");
        let c = unit("c");
        let caller = unit("caller");
        let self_hit = hit(0, &caller).into_self_receiver();
        let external = hit(1, &caller);
        let sample = BTreeSet::from([self_hit.clone(), external.clone()]);
        let capped = || {
            GraphUsageOutcome::Resolved(FuzzyResult::TooManyCallsites {
                short_name: "a".into(),
                total_callsites: 2,
                limit: 1,
                sample_hits: sample.clone(),
            })
        };
        let GraphUsageOutcome::Resolved(FuzzyResult::TooManyCallsites { sample_hits, .. }) =
            assemble_overload_usages([(a.clone(), capped())], 1)
        else {
            panic!("single answer must pass through")
        };
        assert_eq!(sample_hits, sample);
        let other = || {
            GraphUsageOutcome::Resolved(FuzzyResult::success(
                b.clone(),
                BTreeSet::from([hit(2, &caller)]),
            ))
        };
        let FuzzyResult::Incomplete {
            hits_by_overload,
            diagnostics,
            ..
        } = assemble_overload_usages([(a.clone(), capped()), (b.clone(), other())], 1)
            .into_fuzzy_result()
        else {
            panic!("expected incomplete capped answer")
        };
        assert_eq!(hits_by_overload[&a], sample);
        assert!(hits_by_overload[&b].is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "too_many_callsites")
        );
        // Neither contribution is individually capped, but their union is.
        let complete_a =
            GraphUsageOutcome::Resolved(FuzzyResult::success(a.clone(), sample.clone()));
        let FuzzyResult::Incomplete {
            hits_by_overload,
            diagnostics,
            ..
        } = assemble_overload_usages([(a.clone(), complete_a), (b.clone(), other())], 1)
            .into_fuzzy_result()
        else {
            panic!("expected capped union")
        };
        assert_eq!(hits_by_overload[&a], sample);
        assert!(hits_by_overload[&b].is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "too_many_callsites")
        );
        let failure = GraphUsageOutcome::fallback_safe(
            c.fq_name(),
            GraphFailureReason::NoGraphSeed("unavailable"),
            "test",
        );
        let FuzzyResult::Incomplete {
            hits_by_overload,
            diagnostics,
            ..
        } = assemble_overload_usages(
            [(a.clone(), capped()), (b.clone(), other()), (c, failure)],
            1,
        )
        .into_fuzzy_result()
        else {
            panic!("expected partial capped answer")
        };
        // The sample keeps one external site (the limit) and the observed
        // same-owner site, each under the overload that reported it.
        assert_eq!(hits_by_overload[&a], sample);
        assert!(hits_by_overload.get(&b).is_none_or(BTreeSet::is_empty));
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "too_many_callsites")
        );
    }

    #[test]
    #[allow(clippy::result_large_err)]
    #[hardwon("#14923: a capped sibling scan hid later source acquisition failures")]
    fn candidate_union_keeps_late_source_failure_with_cap() {
        let candidates = [unit("a"), unit("b")];
        let enclosing = unit("caller");
        let outcome = union_candidate_usages(&candidates, 0, |candidate| {
            let mut contribution = CandidateUsageHits::default();
            if candidate.identifier() == "a" {
                contribution.hits.insert(hit(0, &enclosing));
            } else {
                contribution
                    .record_source_failure(candidate.source().clone(), "selected source refused");
            }
            Ok(contribution)
        });
        let GraphUsageOutcome::SourceIncomplete {
            result,
            unavailable_sources,
            ..
        } = outcome
        else {
            panic!("expected canonical source coverage");
        };
        assert_eq!(unavailable_sources, vec![candidates[1].source().clone()]);
        let FuzzyResult::Incomplete { diagnostics, .. } = result else {
            panic!("expected incomplete capped result");
        };
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "too_many_callsites")
        );
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "post_admission_source_unavailable")
        );
    }

    #[test]
    #[allow(clippy::result_large_err)]
    #[hardwon("#14923: an all-failed acquisition scan was treated as a fallback-safe decline")]
    fn candidate_union_source_failure_without_hits_is_incomplete() {
        let target = unit("target");
        let result = union_candidate_usages(std::slice::from_ref(&target), 10, |candidate| {
            let mut contribution = CandidateUsageHits::default();
            contribution.record_source_failure(candidate.source().clone(), "unavailable snapshot");
            Ok(contribution)
        })
        .into_fuzzy_result();
        assert!(matches!(result, FuzzyResult::Incomplete { .. }));
    }

    #[test]
    #[allow(clippy::result_large_err)]
    #[hardwon("#2087: eager Rust usage scans exceeded the requested callsite budget")]
    fn candidate_union_bounds_hits_at_deduplicated_external_cap() {
        let candidates = [unit("a"), unit("b"), unit("later_candidate")];
        let enclosing = unit("caller");
        let mut scans = 0;
        let outcome = union_candidate_usages(&candidates, 1, |candidate| {
            scans += 1;

            let site = usize::from(candidate.identifier() == "b");
            Ok(CandidateUsageHits {
                hits: BTreeSet::from([hit(site, &enclosing)]),
                unproven_hits: BTreeSet::new(),
                ..Default::default()
            })
        });

        assert_eq!(scans, 3);
        let GraphUsageOutcome::Resolved(FuzzyResult::TooManyCallsites {
            total_callsites,
            sample_hits,
            ..
        }) = outcome
        else {
            panic!("expected capped result");
        };
        assert_eq!(total_callsites, 2);
        assert_eq!(sample_hits.len(), 1);
    }

    #[test]
    #[allow(clippy::result_large_err)]
    #[hardwon("#2087: duplicate Rust usage hits incorrectly consumed the distinct-callsite budget")]
    fn duplicate_candidate_hits_do_not_trip_the_cap() {
        let candidates = [unit("a"), unit("b")];
        let enclosing = unit("caller");
        let duplicate = hit(0, &enclosing);
        let outcome = union_candidate_usages(&candidates, 1, |_| {
            Ok(CandidateUsageHits {
                hits: BTreeSet::from([duplicate.clone()]),
                unproven_hits: BTreeSet::new(),
                ..Default::default()
            })
        });
        assert!(matches!(
            outcome,
            GraphUsageOutcome::Resolved(FuzzyResult::Success { .. })
        ));
    }

    #[test]
    #[hardwon("#18371: source failures retain structured callsite cap details")]
    fn source_incomplete_preserves_callsite_cap() {
        let target = unit("target");
        let result = GraphUsageOutcome::source_incomplete(
            &target,
            FuzzyResult::TooManyCallsites {
                short_name: "target".into(),
                total_callsites: 9,
                limit: 3,
                sample_hits: BTreeSet::new(),
            },
            vec![SourceAcquisitionFailure {
                file: target.source().clone(),
                detail: "unavailable".into(),
            }],
        );
        let GraphUsageOutcome::SourceIncomplete {
            result: FuzzyResult::Incomplete { diagnostics, .. },
            ..
        } = result
        else {
            panic!("expected incomplete")
        };
        assert!(diagnostics.iter().any(|d| d.callsite_cap
            == Some(crate::analyzer::usages::model::CallsiteCap {
                total_callsites: 9,
                limit: 3
            })));
        assert!(
            diagnostics
                .iter()
                .any(|d| d.reason_kind == "post_admission_source_unavailable")
        );
    }
}
