//! The analysis-side wrappers over [`brokk_bifrost_jvm::java::graph`].
//!
//! The scans themselves moved with the language knowledge. What stays here is
//! the downcast that produces their arguments, the `GraphUsageAnalyzer` /
//! `UsageQueryResolver` / `UsageAnalyzer` strategy shells (all analysis-owned
//! traits), the inverted pass's fan-out and its two `FileState` decoders, the
//! Java-to-Scala cross-language scan, and the dead-code bulk routing predicate.

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::RootedUsageEdges;
use brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec;

use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::capabilities::Cancelled;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
mod shared;

use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer;

use brokk_bifrost_analysis::analyzer::usages::common::language_for_target;

use brokk_bifrost_analysis::analyzer::relational_frontier::resolve_relational_frontier;
use brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome;

use brokk_bifrost_analysis::analyzer::usages::inverted_edges::EdgeNodeDomain;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdgeWeights;

use brokk_bifrost_core::analyzer::usages::inverted_edges::UsageEdges;

use crate::analyzer::usages::java_graph::shared::JavaEdgeResolver;

use crate::analyzer::usages::java_graph::shared::JavaQueryResolver;

use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;

use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageDispatchSpec;

use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use crate::analyzer::JavaAnalyzer;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::analyzer::usages::accumulator::{UsageAccumulator, UsageFlow};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_jvm::java::graph::JavaGraphSource;
use brokk_bifrost_jvm::java::graph::extractor::{
    self, JavaFileEvidenceBuildOutcome, JavaFileEvidenceOmission, JavaFileUsageEvidence,
    OwnedReturnTypeCaches,
};
use brokk_bifrost_jvm::java::graph::inverted::{
    AnnotationOwnerIndex, AnnotationOwnerLookup, JavaEdgeScanCaches,
    scan_file as scan_inverted_file,
};
use brokk_bifrost_jvm::java::graph::resolver::{TargetKind, TargetSpec};
use brokk_bifrost_jvm::java::graph::return_type::{
    FileReturnCache, MethodAnonymousReturnCache, MethodReturnCache,
};

pub(crate) fn record_stopped_graph_work(
    analyzer: &dyn IAnalyzer,
    target: &CodeUnit,
    usages: &UsageAccumulator,
    max_unproven: usize,
    max_usages: usize,
) {
    use brokk_bifrost_core::analyzer::usages::model::UsageHitKind;
    let references = usages
        .hits()
        .len()
        .saturating_add(usages.unproven_hits().len());
    let candidates = usages
        .hits()
        .iter()
        .chain(usages.unproven_hits().iter().take(max_unproven))
        .filter(|hit| {
            matches!(
                hit.kind,
                UsageHitKind::Reference | UsageHitKind::SelfReceiver
            )
        })
        .count()
        .min(max_usages);
    brokk_bifrost_analysis::analyzer::i_analyzer::record_provider_stop_usage_work(
        analyzer, target, references, candidates,
    );
}

/// A JVM graph may encounter a provider stop in any language's cross-scan.
pub(crate) fn guard_jvm_graph(
    analyzer: &dyn IAnalyzer,
    overloads: &[CodeUnit],
    scope: &UsageScanScope<'_>,
    max_usages: usize,
    strategy: &'static str,
    run: impl FnOnce() -> GraphUsageOutcome,
) -> GraphUsageOutcome {
    use brokk_bifrost_core::analyzer::usages::model::{FuzzyResult, UsageHitKind};
    use brokk_bifrost_core::analyzer::usages::outcome::GraphFailureReason;
    let (answer, stopped) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(analyzer, run);
    if !stopped {
        use crate::analyzer::jvm::convention_calls::{CallerLanguages, ConventionCall, classify};
        use crate::analyzer::jvm::dead_code_vetoes::FileCache;
        use brokk_bifrost_core::analyzer::usages::model::UsageAnalysisDiagnostic;
        let can_annotate = match &answer {
            GraphUsageOutcome::Resolved(result)
            | GraphUsageOutcome::ResolvedWithAdvisories { result, .. }
            | GraphUsageOutcome::SourceIncomplete { result, .. } => matches!(
                result,
                FuzzyResult::Success { .. } | FuzzyResult::Incomplete { .. }
            ),
            GraphUsageOutcome::FallbackSafe(_) | GraphUsageOutcome::TerminalFailure(_) => false,
        };
        // Classify even after cancellation: it reads only declaration facts,
        // and an unannotated answer would claim the convention calls complete.
        if !can_annotate {
            return answer;
        }
        let mut cache = FileCache::default();
        let callers = CallerLanguages::default();
        let mut answer = answer;
        for target in overloads {
            let reason = match classify(analyzer, &mut cache, target, &callers) {
                ConventionCall::Possible(reason) | ConventionCall::Unknown(reason) => reason,
                ConventionCall::NotApplicable => continue,
            };
            answer = answer.with_incomplete_diagnostic(
                target,
                UsageAnalysisDiagnostic {
                    fq_name: target.fq_name().to_string(),
                    strategy: strategy.into(),
                    reason_kind: "jvm_convention_call".into(),
                    reason: reason.into(),
                    callsite_cap: None,
                    execution_cause: None,
                },
            );
        }
        return answer;
    }
    let Some(target) = overloads.first() else {
        return answer;
    };
    let result = answer.into_fuzzy_result();
    let (references, candidates) = match &result {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
        }
        | FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_by_overload,
            unproven_total_by_overload,
            ..
        } => {
            let refs = hits_by_overload
                .values()
                .map(|v| v.len())
                .sum::<usize>()
                .saturating_add(unproven_total_by_overload.values().sum());
            let candidates = hits_by_overload
                .values()
                .chain(unproven_by_overload.values())
                .flat_map(|v| v.iter())
                .filter(|hit| {
                    matches!(
                        hit.kind,
                        UsageHitKind::Reference | UsageHitKind::SelfReceiver
                    )
                })
                .count()
                .min(max_usages);
            (refs, candidates)
        }
        FuzzyResult::TooManyCallsites {
            total_callsites,
            sample_hits,
            ..
        } => (
            *total_callsites,
            sample_hits
                .iter()
                .filter(|hit| {
                    matches!(
                        hit.kind,
                        UsageHitKind::Reference | UsageHitKind::SelfReceiver
                    )
                })
                .count()
                .min(max_usages),
        ),
        FuzzyResult::Failure { .. } => (0, 0),
    };
    brokk_bifrost_analysis::analyzer::i_analyzer::record_provider_stop_usage_work(
        analyzer, target, references, candidates,
    );
    GraphUsageOutcome::fallback_safe(
        target.fq_name(),
        if scope.is_cancelled() {
            GraphFailureReason::Cancelled("JVM graph scan cancelled")
        } else {
            GraphFailureReason::MissingAnalyzerCapability("JVM external provider is not prepared")
        },
        strategy,
    )
}

/// Run `visit` with the [`JavaGraphSource`] built from the *dispatching*
/// analyzer.
///
/// A callback rather than a constructor because the request-local relational
/// frontier is valid only while its owned graph computation is being evaluated.
fn try_with_java_graph_source<R>(
    analyzer: &dyn IAnalyzer,
    cancellation: &CancellationToken,
    mut visit: impl FnMut(JavaGraphSource<'_>) -> Result<R, Cancelled>,
) -> Result<R, Cancelled> {
    let scope = AnalyzerQueryScope::with_cancellation(analyzer, cancellation);
    match resolve_relational_frontier(analyzer, cancellation, |frontier| {
        visit(JavaGraphSource {
            token: scope.token(),
            index: analyzer,
            hierarchy: analyzer.type_hierarchy_provider(),
            relational_definitions: frontier,
        })
    }) {
        RelationalFrontierOutcome::Complete(result) => result,
        RelationalFrontierOutcome::Cancelled => Err(Cancelled),
        RelationalFrontierOutcome::Failed(error) => {
            panic!("Java relational helper frontier failed: {error:?}")
        }
    }
}

#[cfg(test)]
fn with_java_graph_source<R>(
    analyzer: &dyn IAnalyzer,
    mut visit: impl FnMut(JavaGraphSource<'_>) -> R,
) -> R {
    try_with_java_graph_source(analyzer, &CancellationToken::new(), |graph| {
        Ok(visit(graph))
    })
    .unwrap()
}

/// Build one Java file's exact, uncapped evidence inside the shared relational
/// frontier. The returned value owns every row and can therefore be handed to
/// a snapshot cache without retaining request-local mutable state.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_java_file_usage_evidence(
    relational_session: &brokk_bifrost_analysis::analyzer::relational_frontier::RelationalFrontierSession<'_>,
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    spec: &TargetSpec,
    return_caches: &OwnedReturnTypeCaches,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> JavaFileEvidenceBuildOutcome {
    let outcome = relational_session.resolve_owned("java_semantic_scan", |frontier| {
        let graph = JavaGraphSource {
            token,
            index: analyzer,
            hierarchy: analyzer.type_hierarchy_provider(),
            relational_definitions: frontier.as_ref(),
        };
        extractor::scan_file_evidence(
            java,
            token,
            &graph,
            file,
            spec,
            &return_caches.caches(),
            cancellation,
        )
    });
    #[cfg(any(test, feature = "test-support"))]
    if matches!(&outcome, brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(JavaFileEvidenceBuildOutcome::Complete(evidence)) if !evidence.hits.is_empty())
        && brokk_bifrost_core::analyzer::carried_context::unprepared_after_usage_scan_for_test()
    {
        analyzer.record_query_incomplete(
            brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProviderNotPrepared,
        );
    }
    match outcome {
        brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Complete(
            evidence,
        ) => evidence,
        brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Cancelled => {
            JavaFileEvidenceBuildOutcome::Cancelled
        }
        brokk_bifrost_core::analyzer::definition_lookup::RelationalFrontierOutcome::Failed(_) => {
            JavaFileEvidenceBuildOutcome::Omitted(JavaFileEvidenceOmission::RelationalFrontier)
        }
    }
}

pub(crate) fn merge_java_file_evidence(
    evidence: JavaFileUsageEvidence,
    usages: &mut UsageAccumulator,
) -> UsageFlow {
    usages.merge(
        evidence.hits,
        evidence.unproven_hits,
        evidence.raw_match_count,
    )
}

/// Adapt the JVM-owned producer result to the snapshot cache's owned value.
///
/// The cache deliberately has its own representation so it can account for
/// retained bytes without making the language crate depend on analysis. This
/// conversion is the only boundary between those representations; omitted
/// and cancelled producer outcomes remain non-publishable cache outcomes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_java_file_cache_evidence(
    relational_session: &brokk_bifrost_analysis::analyzer::relational_frontier::RelationalFrontierSession<'_>,
    analyzer: &dyn IAnalyzer,
    java: &JavaAnalyzer,
    token: QueryToken<'_>,
    file: &ProjectFile,
    spec: &TargetSpec,
    return_caches: &OwnedReturnTypeCaches,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome {
    match build_java_file_usage_evidence(
        relational_session,
        analyzer,
        java,
        token,
        file,
        spec,
        return_caches,
        cancellation,
    ) {
        JavaFileEvidenceBuildOutcome::Complete(evidence) => {
            brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Complete(
                brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::FileUsageEvidence::new(
                    evidence.hits,
                    evidence.unproven_hits,
                    evidence.raw_match_count,
                ),
            )
        }
        JavaFileEvidenceBuildOutcome::Omitted(reason) => {
            brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Omitted(
                java_cache_omission(reason),
            )
        }
        JavaFileEvidenceBuildOutcome::Cancelled => {
            brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceBuildOutcome::Cancelled
        }
    }
}

pub(crate) fn java_cache_omission(
    reason: JavaFileEvidenceOmission,
) -> brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission {
    match reason {
                    JavaFileEvidenceOmission::SourceRead => {
                        brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::SourceRead
                    }
                    JavaFileEvidenceOmission::Parse => {
                        brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::Parse
                    }
                    JavaFileEvidenceOmission::StoreProvider => {
                        brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::StoreProvider
                    }
                    JavaFileEvidenceOmission::ClassRange => {
                        brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::ClassRange
                    }
                    JavaFileEvidenceOmission::RelationalFrontier => {
                        brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::RelationalFrontier
                    }
                    JavaFileEvidenceOmission::UnavailableCapability => {
                        brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission::UnavailableCapability
                    }
                }
}

pub(crate) fn merge_java_cached_file_evidence(
    evidence: &brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::FileUsageEvidence,
    usages: &mut UsageAccumulator,
) -> UsageFlow {
    usages.merge(
        evidence.hits.iter().cloned(),
        evidence.unproven_hits.iter().cloned(),
        evidence.raw_match_count,
    )
}

pub(crate) fn build_java_usage_edges<F>(
    analyzer: &dyn IAnalyzer,
    nodes: &HashSet<String>,
    kinds: &brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds,
    units: &[&CodeUnit],
    keep_file: F,
) -> Option<UsageEdges>
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    with_java_edge_resolver(analyzer, |resolver| {
        resolver.build_edges(analyzer, nodes, kinds, units, keep_file)
    })
}

pub(crate) fn build_rooted_java_usage_edges<F>(
    analyzer: &dyn IAnalyzer,
    cancellation: &CancellationToken,
    callers: &HashSet<String>,
    keep_file: F,
) -> Option<RootedUsageEdges>
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    with_java_edge_resolver(analyzer, |resolver| {
        resolver.build_rooted_edges(analyzer, cancellation, callers, keep_file)
    })
}

pub(crate) fn build_java_usage_edge_weights<F>(
    analyzer: &dyn IAnalyzer,
    nodes: &HashSet<String>,
    kinds: &brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds,
    units: &[&CodeUnit],
    keep_file: F,
) -> Option<UsageEdgeWeights>
where
    F: Fn(&ProjectFile) -> bool + Sync,
{
    with_java_edge_resolver(analyzer, |resolver| {
        resolver.build_edge_weights(analyzer, nodes, kinds, units, keep_file)
    })
}

fn with_java_edge_resolver<'a, T>(
    analyzer: &'a dyn IAnalyzer,
    build: impl FnOnce(JavaEdgeResolver<'a>) -> Result<T, Cancelled>,
) -> Option<T> {
    let resolver = JavaEdgeResolver::try_new(analyzer)?;
    build(resolver).ok()
}

/// Collect hits on a JVM *type* target declared in another JVM language from
/// Java and Scala source.
///
/// The mirror of `kotlin_graph::scan_kotlin_files_for_jvm_type`. Java's scan and
/// its Scala scanner both resolve a written type name through the file's own
/// import and package rules against the realm-wide declaration index, so what a
/// Kotlin class needs from them is the file set, not new resolution.
///
/// Type targets only, for the same reason as the Kotlin direction: a member
/// reference binds by the *target* language's member-lookup rules, and answering
/// one language's member question with another's would be guessing.
pub(crate) fn java_source_omission(
    file: &ProjectFile,
    reason: brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission,
) -> Option<brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure> {
    use brokk_bifrost_analysis::analyzer::usages::usage_evidence_cache::UsageEvidenceOmission as O;
    match reason {
        O::SourceRead | O::StoreProvider | O::Parse => Some(
            brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure::operational(
                file.clone(),
                format!("Java source acquisition: {reason:?}"),
            ),
        ),
        _ => None,
    }
}

pub(crate) fn scan_jvm_files_for_foreign_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    candidate_files: &HashSet<ProjectFile>,
    target: &CodeUnit,
    usages: &mut UsageAccumulator,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    source_failures: &mut Vec<
        brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure,
    >,
) {
    let Some(spec) = scan_java_files_for_foreign_type(
        analyzer,
        token,
        candidate_files,
        target,
        usages,
        cancellation,
        source_failures,
    ) else {
        return;
    };
    scan_scala_files_for_java_target(
        analyzer,
        candidate_files,
        &spec,
        usages,
        cancellation,
        source_failures,
    );
}

/// Collect hits on a Kotlin or Scala *type* target from Java source only. A
/// Scala target's own query scans Scala files itself.
///
/// Returns the Java target spec when the Java half finished and other files may
/// still be scanned against it, and `None` when the scan stopped: the budget was
/// reached, a file's evidence was omitted or the scan was cancelled, or the
/// target is not a type Java can name.
pub(crate) fn scan_java_files_for_foreign_type(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    candidate_files: &HashSet<ProjectFile>,
    target: &CodeUnit,
    usages: &mut UsageAccumulator,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    source_failures: &mut Vec<
        brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure,
    >,
) -> Option<TargetSpec> {
    if usages.limit_reached() || !target.is_class() {
        return None;
    }
    let java = resolve_analyzer::<JavaAnalyzer>(analyzer)?;
    let relational_session =
        brokk_bifrost_analysis::analyzer::relational_frontier::RelationalFrontierSession::new(
            analyzer,
            cancellation,
        );
    let spec = TargetSpec::from_target(java, target)?;
    let mut java_files: Vec<ProjectFile> = candidate_files
        .iter()
        .filter(|file| {
            brokk_bifrost_core::analyzer::common::language_for_file(file) == Language::Java
        })
        .cloned()
        .collect();
    java_files.sort();
    let return_caches = OwnedReturnTypeCaches::new(java.read_capability());
    for file in &java_files {
        let (evidence, stopped) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_provider_stop_during(
                analyzer,
                || {
                    build_java_file_usage_evidence(
                        &relational_session,
                        analyzer,
                        java,
                        token,
                        file,
                        &spec,
                        &return_caches,
                        cancellation,
                    )
                },
            );
        if stopped {
            if let JavaFileEvidenceBuildOutcome::Complete(evidence) = evidence {
                merge_java_file_evidence(evidence, usages);
            }
            record_stopped_graph_work(analyzer, target, usages, usize::MAX, usize::MAX);
            return None;
        }
        match evidence {
            JavaFileEvidenceBuildOutcome::Complete(evidence) => {
                if merge_java_file_evidence(evidence, usages) == UsageFlow::LimitReached {
                    return None;
                }
            }
            JavaFileEvidenceBuildOutcome::Omitted(reason) => {
                brokk_bifrost_core::profiling::note_with(|| {
                    format!("Java file evidence omitted for {:?}: {reason:?}", file)
                });
                if let Some(failure) = java_source_omission(file, java_cache_omission(reason)) {
                    source_failures.push(failure);
                    continue;
                }
                return None;
            }
            JavaFileEvidenceBuildOutcome::Cancelled => return None,
        }
    }
    Some(spec)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JavaDeadCodeBulkEligibility {
    BulkSafe,
    NeedsPrecise,
}

pub(crate) fn dead_code_bulk_eligibility(
    analyzer: &dyn IAnalyzer,
    _token: QueryToken<'_>,
    target: &CodeUnit,
    overloaded_fqns: &HashSet<String>,
    static_imports_present: bool,
    scala_files_present: bool,
) -> JavaDeadCodeBulkEligibility {
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return JavaDeadCodeBulkEligibility::NeedsPrecise;
    };
    let Some(kind) = TargetSpec::kind_for_target(java, target) else {
        return JavaDeadCodeBulkEligibility::NeedsPrecise;
    };
    match kind {
        TargetKind::Type if scala_files_present => JavaDeadCodeBulkEligibility::NeedsPrecise,
        TargetKind::Type => JavaDeadCodeBulkEligibility::BulkSafe,
        TargetKind::Method if scala_files_present => JavaDeadCodeBulkEligibility::NeedsPrecise,
        TargetKind::Method if static_imports_present => JavaDeadCodeBulkEligibility::NeedsPrecise,
        TargetKind::Method if overloaded_fqns.contains(target.fq_name().as_str()) => {
            JavaDeadCodeBulkEligibility::NeedsPrecise
        }
        TargetKind::Method => JavaDeadCodeBulkEligibility::BulkSafe,
        TargetKind::Constructor | TargetKind::Field => JavaDeadCodeBulkEligibility::NeedsPrecise,
    }
}

#[derive(Default)]
pub struct JavaUsageGraphStrategy {
    _private: (),
}

impl JavaUsageGraphStrategy {
    pub const fn new() -> Self {
        Self { _private: () }
    }

    pub fn can_handle(target: &CodeUnit) -> bool {
        language_for_target(target) == Language::Java
    }
}

impl GraphUsageAnalyzer for JavaUsageGraphStrategy {
    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        crate::analyzer::usages::java_graph::guard_jvm_graph(
            analyzer,
            overloads,
            scan_scope,
            max_usages,
            "JavaUsageGraphStrategy",
            || {
                brokk_bifrost_analysis::analyzer::usages::traits::dispatch_graph_usage_query::<
                    JavaQueryResolver<'_>,
                >(
                    analyzer,
                    overloads,
                    scan_scope,
                    max_usages,
                    GraphUsageDispatchSpec {
                        target_language: Language::Java,
                        unsupported_target: "target is not Java",
                        missing_analyzer: "analyzer does not expose JavaAnalyzer",
                        strategy: "JavaUsageGraphStrategy",
                    },
                )
            },
        )
    }
}

/// Collect hits on a Java target from Scala source, when the workspace has a
/// Scala analyzer to read Scala's own imports and declarations with.
///
/// The scan is the Scala query walk itself (#1859): the walk types receivers,
/// the foreign catalog matches the owner's normalized fqn plus the member name
/// under Java's own arity rules, and a receiver that cannot be typed lands in
/// the unproven channel. What stays here is the downcast that produces the
/// scan's `ScalaSource`.
///
/// `false` when the Scala frontier failed, so the Scala half of the answer is
/// incomplete.
pub(crate) fn scan_scala_files_for_java_target(
    analyzer: &dyn IAnalyzer,
    candidate_files: &HashSet<ProjectFile>,
    spec: &TargetSpec,
    usages: &mut UsageAccumulator,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    source_failures: &mut Vec<
        brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure,
    >,
) -> bool {
    // A reached budget already decides the answer; scanning more files would
    // only grow a total nobody reads past the cap.
    if usages.limit_reached() {
        return true;
    }
    let Some(scala) = resolve_analyzer::<crate::analyzer::ScalaAnalyzer>(analyzer) else {
        return true;
    };
    let Some(java) = resolve_analyzer::<JavaAnalyzer>(analyzer) else {
        return true;
    };
    scan_scala_files_for_foreign_target(
        analyzer,
        scala,
        java,
        candidate_files,
        spec,
        usages,
        cancellation,
        source_failures,
    )
}

/// One foreign catalog for the Java (or other JVM-language) target family,
/// then the ordinary per-file Scala query scan on the query's relational
/// frontier, with a hit sink that also keeps unproven receiver references.
/// The walk's realm questions -- is this spelling a Java or Kotlin class? --
/// go through the same frontier, so they batch in its barriers instead of
/// costing one synchronous store read per candidate spelling.
#[allow(clippy::too_many_arguments)]
fn scan_scala_files_for_foreign_target(
    analyzer: &dyn IAnalyzer,
    scala: &crate::analyzer::ScalaAnalyzer,
    java: &JavaAnalyzer,
    candidate_files: &HashSet<ProjectFile>,
    spec: &TargetSpec,
    usages: &mut UsageAccumulator,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    source_failures: &mut Vec<
        brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure,
    >,
) -> bool {
    use brokk_bifrost_analysis::analyzer::relational_frontier::RelationalItemFrontierOutcome;

    use crate::analyzer::usages::scala_graph::shared::ScalaFrontierScan;

    use crate::analyzer::usages::scala_graph::shared::ScalaFrontierSeedOutcome;

    use crate::analyzer::usages::scala_graph::shared::foreign_jvm_languages;

    use crate::analyzer::usages::scala_graph::shared::prepare_scala_files;
    use brokk_bifrost_jvm::scala::graph::query::{ScalaFileEligibility, ScalaQueryTargetCatalog};

    // Subtype receivers (#1859): a receiver typed as a descendant of the Java
    // owner dispatches to the inherited member, so the catalog's owner set is
    // the receiver set plus every descendant the dispatching analyzer can see.
    // The realm hierarchy is one-directional: a Scala class extending a Java
    // base records no ancestor edge, so a Scala-subclass receiver stays a
    // documented miss until that hierarchy work lands.
    let mut receiver_owners = spec.receiver_owner_fq_names.clone();
    if matches!(spec.kind, TargetKind::Method | TargetKind::Field)
        && let Some(hierarchy) = analyzer.type_hierarchy_provider()
    {
        let descendants = hierarchy.get_descendants(&spec.owner);
        if !descendants.is_complete() {
            brokk_bifrost_analysis::analyzer::record_descendant_query_failure(analyzer);
            return false;
        }
        for descendant in descendants.edges {
            if descendant.is_class() {
                receiver_owners.insert(descendant.fq_name());
            }
        }
    }
    let catalog = ScalaQueryTargetCatalog::build_foreign_jvm(spec, java, &receiver_owners);
    let member_name = spec.member_name.as_str();
    let owner_name = spec.owner.identifier();
    let mut files: Vec<(ProjectFile, ScalaFileEligibility)> = candidate_files
        .iter()
        .filter(|file| {
            brokk_bifrost_core::analyzer::common::language_for_file(file) == Language::Scala
        })
        .cloned()
        .map(|file| (file, ScalaFileEligibility::All))
        .collect();
    files.sort_by(|(left, _), (right, _)| left.cmp(right));
    let scan = match ScalaFrontierScan::seed(scala, analyzer, cancellation) {
        ScalaFrontierSeedOutcome::Ready(scan) => scan,
        ScalaFrontierSeedOutcome::Cancelled => return true,
        ScalaFrontierSeedOutcome::Failed(reason) => {
            brokk_bifrost_core::profiling::note_with(|| {
                format!("Scala scan for a JVM target skipped: {reason}")
            });
            return false;
        }
    };
    // The retired scanner's cheap gate: a file that spells neither the
    // member nor its owner cannot reference the target.
    let (prepared, failures) =
        prepare_scala_files(analyzer, scala, files, cancellation, |source| {
            source.contains(member_name) || source.contains(owner_name)
        });
    source_failures.extend(failures);
    let scan_files: Vec<ProjectFile> = prepared.iter().map(|file| file.file.clone()).collect();
    scan.prefetch_file_facts(&scan_files);
    let realm_languages = foreign_jvm_languages(analyzer);
    let scope = AnalyzerQueryScope::new(analyzer);
    let results = match scan.scan(
        analyzer,
        scope.token(),
        &prepared,
        &catalog,
        1,
        usages.empty_like(),
        Some(&realm_languages),
        true,
    ) {
        RelationalItemFrontierOutcome::Complete(results) => {
            results.into_iter().map(Some).collect::<Vec<_>>()
        }
        RelationalItemFrontierOutcome::Cancelled(results) => results,
        RelationalItemFrontierOutcome::Failed(error) => {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "Scala file frontier failed for a JVM target: {}",
                    error.message()
                )
            });
            return false;
        }
    };
    for file_scan in results.into_iter().flatten() {
        for target_hits in file_scan.hits {
            usages.merge(target_hits, [], 0);
        }
        usages.merge([], file_scan.unproven_hits, 0);
    }
    true
}

#[cfg(test)]
thread_local! {
    static ANNOTATION_OWNER_INDEX_BUILDS: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
}

struct LazyAnnotationOwners<'a> {
    nodes: &'a HashSet<String>,
    inventory: &'a brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds,
    units: &'a [&'a CodeUnit],
    index: std::sync::OnceLock<AnnotationOwnerIndex>,
    #[cfg(test)]
    counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl<'a> LazyAnnotationOwners<'a> {
    fn new(
        nodes: &'a HashSet<String>,
        inventory: &'a brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds,
        units: &'a [&'a CodeUnit],
    ) -> Self {
        Self {
            nodes,
            inventory,
            units,
            index: std::sync::OnceLock::new(),
            #[cfg(test)]
            counter: ANNOTATION_OWNER_INDEX_BUILDS.with(std::sync::Arc::clone),
        }
    }
}

impl AnnotationOwnerLookup for LazyAnnotationOwners<'_> {
    fn get(&self) -> &AnnotationOwnerIndex {
        self.index.get_or_init(|| {
            #[cfg(test)]
            self.counter
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            annotation_owner_index(self.nodes, self.inventory, self.units)
        })
    }
}

fn annotation_owner_index(
    nodes: &HashSet<String>,
    inventory: &brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds,
    units: &[&CodeUnit],
) -> AnnotationOwnerIndex {
    for key in nodes {
        assert!(
            inventory.contains_key(key),
            "graph node has indexed declaration kinds"
        );
    }
    brokk_bifrost_core::analyzer::usages::inverted_edges::owner_member_index(
        &brokk_bifrost_jvm::JavaKnowledge,
        units
            .iter()
            .copied()
            .filter(|unit| nodes.contains(unit.fq_name_str())),
    )
}

/// The whole-workspace inverted pass: the shared driver's parallel fan-out plus
/// on-demand parsing, with
/// [`brokk_bifrost_jvm::java::graph::inverted::scan_file`] resolving each file.
///
/// The two per-file indexes are built here rather than crate-side because both
/// have a `FileState` fast path, and `FileState` is analysis-crate-private
/// (Ruby's `forward_owner_relation_facts` precedent: decode on this side, hand
/// the decoded facts across).
#[allow(clippy::too_many_arguments)]
fn build_java_edges<Output, F>(
    analyzer: &dyn IAnalyzer,
    cancellation: &CancellationToken,
    java: &JavaAnalyzer,
    files: &[ProjectFile],
    file_states: &brokk_bifrost_core::hash::HashMap<
        ProjectFile,
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
    >,
    domain: EdgeNodeDomain<'_>,
    annotation_owners: Option<&dyn AnnotationOwnerLookup>,
    keep_file: F,
) -> Result<Output, Cancelled>
where
    Output: brokk_bifrost_analysis::analyzer::usages::inverted_edges::UsageEdgeBuildOutput<String>,
    F: Fn(&ProjectFile) -> bool + Sync,
{
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    let retains_non_graph_inbound = Output::RETAINS_NON_GRAPH_INBOUND;

    use brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex;

    use brokk_bifrost_analysis::analyzer::usages::inverted_edges::try_build_edge_output;

    use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_file_declarations_from_state_with_file_scope;

    use brokk_bifrost_analysis::analyzer::usages::inverted_edges::build_file_declarations_with_file_scope;

    use brokk_bifrost_analysis::analyzer::usages::inverted_edges::class_range_index_from_state;

    use brokk_bifrost_analysis::analyzer::usages::inverted_edges::try_collect_file_edges_with_domain;
    use brokk_bifrost_core::analyzer::usages::parsed_tree::parse_tree_sitter_source;

    let language = tree_sitter_java::LANGUAGE.into();
    let method_return_cache: MethodReturnCache = Default::default();
    let method_anonymous_return_cache: MethodAnonymousReturnCache = Default::default();
    let file_return_cache: FileReturnCache = Default::default();
    let reads = java.read_capability();
    let caches = JavaEdgeScanCaches {
        annotation_owners,
        reads: &reads,
        method_return: &method_return_cache,
        method_anonymous_return: &method_anonymous_return_cache,
        file_return: &file_return_cache,
    };
    try_with_java_graph_source(analyzer, cancellation, |graph| {
        try_build_edge_output(files, Some(cancellation), &keep_file, |file| {
            let state = file_states.get(file);
            let include_file_scope =
                brokk_bifrost_analysis::analyzer::common::is_java_module_descriptor_file(file);
            let mut declarations = state
                .map(|state| {
                    build_file_declarations_from_state_with_file_scope(state, include_file_scope)
                })
                .unwrap_or_else(|| {
                    build_file_declarations_with_file_scope(analyzer, file, include_file_scope)
                });
            if include_file_scope {
                let file_scope = CodeUnit::file_scope(file.clone());
                let file_scope_key = file_scope.fq_name();
                if !declarations
                    .enclosers
                    .iter()
                    .any(|(_, _, key)| key == &file_scope_key)
                    && let Some(source) = analyzer.indexed_source(file)
                {
                    declarations.add_file_scope(file_scope, source.len());
                }
            }
            let class_ranges = state
                .map(class_range_index_from_state)
                .unwrap_or_else(|| ClassRangeIndex::build(analyzer, file));
            let Some(parsed) = analyzer
                .indexed_source(file)
                .and_then(|source| parse_tree_sitter_source(source, ParseSpec::whole(&language)))
            else {
                return Ok(None);
            };
            try_collect_file_edges_with_domain(file, domain, &parsed, declarations, |input| {
                scan_inverted_file(
                    java,
                    token,
                    &graph,
                    file,
                    input,
                    class_ranges,
                    &caches,
                    retains_non_graph_inbound,
                    cancellation,
                )
            })
            .map(Some)
        })
    })
}

#[cfg(test)]
mod relational_inverted_tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22085: Java constructor edges read past an ambiguous owner"
    )]
    fn ambiguous_java_constructor_edges_retain_unproven_inbound() {
        // Inner constructors share each parameter signature with a same-named method.
        // Their metadata alternatives disagree even though the constructor exists.
        let project=InlineTestProject::with_language(Language::Java)
        .file("p/Widget.java","package p; public class Widget { public static class Inner { public Inner(){} public Inner(int x){} public void Inner(){} public void Inner(int x){} } }")
        .file("q/Widget.java","package q; public class Widget {}")
        .file("pkg/Type.java","package pkg; public class Type { public Type(){} }")
        .file("a/Outer.java","package a; class Outer { static class Inner { Inner(){} } }")
        .file("a/Foo.java","package a; class Foo { Foo(){} Foo(int x){} }")
        .file("a/Bar.java","package a; class Bar { void Bar(){} }")
        .file("a/Calls.java","package a; class Calls { void zero(){ new Foo(); } void one(){ new Foo(1); } void reference(){ Object f=Foo::new; } void control(){ new Bar(); } }")
        .file("a/Use.java","package a; import p.*; import q.*; class Use { void run(){\nObject x=Outer.Inner::new;\nObject y=pkg.Type::new;\nnew Widget.Inner();\n} }")
        .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let nodes = declarations.iter().map(CodeUnit::fq_name).collect();
        let inventory =
            brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                &declarations,
            );
        let closed = build_java_usage_edges(
            &analyzer,
            &nodes,
            &inventory,
            &declarations.iter().collect::<Vec<_>>(),
            |_| true,
        )
        .unwrap();
        let proven = |name: &str| {
            closed
                .edges
                .contains_key(&("a.Use.run".into(), name.into()))
        };
        for name in [
            "a.Outer.Inner",
            "a.Outer.Inner.Inner",
            "pkg.Type",
            "pkg.Type.Type",
        ] {
            assert!(proven(name), "{name} {:?}", closed.edges);
        }
        for method in ["zero", "one", "reference"] {
            assert!(
                closed
                    .edges
                    .contains_key(&(format!("a.Calls.{method}"), "a.Foo.Foo".into())),
                "{method} {:?}",
                closed.edges
            );
        }
        let control = |name: &str| {
            closed
                .edges
                .contains_key(&("a.Calls.control".into(), name.into()))
        };
        assert!(control("a.Bar"));
        assert!(!control("a.Bar.Bar"));
        assert!(!closed.unproven_inbound.contains_key("a.Bar.Bar"));
        let ctor = "p.Widget.Inner.Inner";
        assert!(!proven(ctor));
        assert_eq!(closed.unproven_inbound.get(ctor), Some(&1));
    }

    use crate::analyzer::usages::java_graph::*;

    use crate::analyzer::JavaAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::model::ProjectFile;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_core::analyzer::usages::model::{FuzzyResult, UsageHitKind, UsageProof};
    use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
    use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex};

    #[test]
    fn annotation_owner_index_is_built_once_and_does_not_probe_unrelated_methods() {
        fn run(other_count: usize, use_count: usize) -> (usize, usize) {
            let mut builder = InlineTestProject::with_language(Language::Java);
            for n in 0..other_count {
                builder = builder.file(
                    format!("Other{n}.java"),
                    format!("class Other{n} {{ int value() {{ return 0; }} }}"),
                );
            }
            for n in 0..use_count.max(1) {
                let annotations = if use_count == 0 {
                    ""
                } else {
                    "@SuppressWarnings(\"x\") int x = 0; @Missing(\"y\") int y = 1;"
                };
                builder = builder.file(
                    format!("Use{n}.java"),
                    format!("class Use{n} {{ void f() {{ {annotations} }} }}"),
                );
            }
            let project = builder.build();
            let analyzer = JavaAnalyzer::from_project(project.project().clone());
            let declarations = analyzer.all_declarations().collect::<Vec<_>>();
            let nodes = declarations.iter().map(CodeUnit::fq_name).collect();
            let inventory =
                brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                    &declarations,
                );
            analyzer.reset_definition_query_count_for_test();
            let before = ANNOTATION_OWNER_INDEX_BUILDS
                .with(|count| count.load(std::sync::atomic::Ordering::Relaxed));
            let _edges = build_java_usage_edges(
                &analyzer,
                &nodes,
                &inventory,
                &declarations.iter().collect::<Vec<_>>(),
                |file| file.rel_path().to_string_lossy().starts_with("Use"),
            )
            .unwrap();
            let builds = ANNOTATION_OWNER_INDEX_BUILDS
                .with(|count| count.load(std::sync::atomic::Ordering::Relaxed) - before);
            (analyzer.definition_query_count_for_test(), builds)
        }
        let small = run(1, 1);
        let large = run(50, 1);
        assert_eq!(
            small.0, large.0,
            "definitions probes must not scale with unrelated value methods"
        );
        assert_eq!((run(1, 0).1, small.1, large.1, run(1, 4).1), (0, 1, 1, 1));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22368: inverted Java scans continued through cancellation"
    )]
    fn cancelled_inverted_java_build_discards_the_whole_graph() {
        use brokk_bifrost_analysis::analyzer::usages::inverted_edges::{
            UsageEdgeBuildResult, UsageEdgesCache, cached_dead_code_usage_edges,
        };
        use brokk_bifrost_core::analyzer::capabilities::Cancelled;
        use brokk_bifrost_core::cancellation::CancellationToken;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Default)]
        struct StopAtAnnotation {
            index: AnnotationOwnerIndex,
            cancellation: CancellationToken,
            visits: AtomicUsize,
        }
        impl AnnotationOwnerLookup for StopAtAnnotation {
            fn get(&self) -> &AnnotationOwnerIndex {
                self.visits.fetch_add(1, Ordering::Relaxed);
                self.cancellation.cancel();
                &self.index
            }
        }

        let mut project = InlineTestProject::with_language(Language::Java);
        for n in 0..4 {
            project = project.file(
                format!("Use{n}.java"),
                format!("class Use{n} {{ void f() {{ @Missing(\"x\") int x = 0; @Missing(\"y\") int y = 1; }} }}"),
            );
        }
        let project = project.build();
        let (analyzer, nodes, _, _) = bare_annotation_inputs(&project);
        let files = brokk_bifrost_analysis::analyzer::usages::common::analyzable_usage_graph_files(
            &analyzer,
            Language::Java,
        )
        .unwrap();
        let cache = UsageEdgesCache::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            "test.java_edges",
            1024 * 1024,
        );
        let stop = StopAtAnnotation::default();
        let started = AtomicUsize::new(0);
        // One worker makes the number of files already in flight deterministic.
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap()
            .install(|| {
                let _scope = AnalyzerQueryScope::with_cancellation(&analyzer, &stop.cancellation);
                let answer = cached_dead_code_usage_edges(&analyzer, &cache, &nodes, |_| {
                    let result: Result<UsageEdges, Cancelled> = build_java_edges(
                        &analyzer,
                        &stop.cancellation,
                        &analyzer,
                        &files,
                        &Default::default(),
                        EdgeNodeDomain::Closed(&nodes),
                        Some(&stop),
                        |_| {
                            started.fetch_add(1, Ordering::Relaxed);
                            true
                        },
                    );
                    assert_eq!(stop.visits.load(Ordering::Relaxed), 1);
                    assert_eq!(started.load(Ordering::Relaxed), 1);
                    assert!(matches!(result, Err(Cancelled)));
                    result.ok().map(UsageEdgeBuildResult::Complete)
                });
                assert!(answer.is_none());
            });
        assert_eq!(started.load(Ordering::Relaxed), 1);
        assert_eq!(cache.entry_count(), 0);
    }

    fn bare_annotation_inputs(
        project: &crate::inline_project::BuiltInlineTestProject,
    ) -> (
        JavaAnalyzer,
        HashSet<String>,
        brokk_bifrost_core::analyzer::usages::inverted_edges::DeclarationKinds,
        Vec<CodeUnit>,
    ) {
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let nodes = declarations.iter().map(CodeUnit::fq_name).collect();
        let inventory =
            brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                &declarations,
            );
        (analyzer, nodes, inventory, declarations)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22231: a bare annotation name was classified Other instead of Type"
    )]
    fn bare_annotation_names_count_as_type_references() {
        let project = InlineTestProject::with_language(Language::Java)
            .file("p/Marker.java", "package p; public @interface Marker {}")
            .file(
                "p/Use.java",
                "package p; @Marker class Use { @Marker void m() {} }",
            )
            .build();
        let (analyzer, nodes, inventory, declarations) = bare_annotation_inputs(&project);
        let weights = build_java_usage_edge_weights(
            &analyzer,
            &nodes,
            &inventory,
            &declarations.iter().collect::<Vec<_>>(),
            |_| true,
        )
        .unwrap();
        let counts = weights
            .edges
            .iter()
            .filter(|((_, callee), _)| callee == "p.Marker")
            .map(|(key, counts)| (key.0.clone(), *counts))
            .collect::<Vec<_>>();
        assert!(!counts.is_empty(), "{:?}", weights.edges);
        for (caller, counts) in &counts {
            assert!(
                counts.types > 0 && counts.other == 0 && counts.calls == 0 && counts.members == 0,
                "{caller}: {counts:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22231: an unresolved bare annotation marked every same-named workspace class"
    )]
    fn unresolved_bare_annotation_marks_only_bindable_types() {
        // A gap in the owner proof keeps unproven evidence for each type the
        // name can bind, and for nothing the file's imports rule out.
        let marker = |package: &str| {
            (
                format!("{package}/Marker.java"),
                format!("package {package}; public @interface Marker {{}}"),
            )
        };
        // (files, unproven targets, targets with no evidence)
        type Case = (
            Vec<(String, String)>,
            &'static [&'static str],
            &'static [&'static str],
        );
        let cases: [Case; 3] = [
            (
                vec![
                    marker("a"),
                    marker("b"),
                    marker("c"),
                    (
                        "p/package-info.java".into(),
                        "@Marker package p;\nimport a.*;\nimport b.*;\n".into(),
                    ),
                ],
                &["a.Marker", "b.Marker"],
                &["c.Marker"],
            ),
            (
                vec![
                    marker("a"),
                    marker("b"),
                    (
                        "q/Use.java".into(),
                        "package q; import a.Marker; import static java.lang.Math.*; @Marker class Use {}"
                            .into(),
                    ),
                ],
                &["a.Marker"],
                &["b.Marker"],
            ),
            (
                vec![
                    ("p/Override.java".into(), "package p; public class Override {}".into()),
                    // A member type of the spelling stays possible (it could be
                    // inherited), which also shows the gap branch ran.
                    (
                        "r/Holder.java".into(),
                        "package r; public class Holder { public @interface Override {} }".into(),
                    ),
                    (
                        "q/Use.java".into(),
                        "package q; class Use { @Override public String toString() { return \"\"; } }"
                            .into(),
                    ),
                ],
                &["r.Holder.Override"],
                &["p.Override"],
            ),
        ];
        for (files, present, absent) in cases {
            let mut builder = InlineTestProject::with_language(Language::Java);
            for (path, source) in &files {
                builder = builder.file(path, source);
            }
            let project = builder.build();
            let (analyzer, nodes, inventory, declarations) = bare_annotation_inputs(&project);
            let edges = build_java_usage_edges(
                &analyzer,
                &nodes,
                &inventory,
                &declarations.iter().collect::<Vec<_>>(),
                |_| true,
            )
            .unwrap();
            let context = format!(
                "{files:?}: {:?} {:?} {:?}",
                edges.edges, edges.unproven_inbound, edges.non_graph_inbound
            );
            for key in present {
                assert!(
                    edges.unproven_inbound.contains_key(*key),
                    "{key}: {context}"
                );
            }
            for key in absent {
                assert!(
                    !edges.unproven_inbound.contains_key(*key)
                        && !edges.non_graph_inbound.contains_key(*key)
                        && !edges
                            .edges
                            .keys()
                            .any(|(_, callee)| callee.as_str() == *key),
                    "{key}: {context}"
                );
            }
        }
    }

    #[test]
    fn annotation_owner_closed_and_rooted_unproven_rows_agree() {
        let mut builder = InlineTestProject::with_language(Language::Java);
        for n in 0..50 {
            builder = builder.file(
                format!("Other{n}.java"),
                format!("class Other{n} {{ int value() {{ return 0; }} }}"),
            );
        }
        let project = builder
            .file("a/Ann.java", "package a; public @interface Ann { int value(); }")
            .file("b/Ann.java", "package b; public @interface Ann { int value(); }")
            .file("p/Use.java", "package p; import a.*; import b.*; class Use { void f() { @Ann(1) int x = 0; @SuppressWarnings(\"unchecked\") int y = 0; @SuppressWarnings(\"unused\") int z = 0; } }")
            .file("p/Money.java", "package p; class Money { int value() { @SuppressWarnings(\"x\") int x = 0; return x; } }")
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let nodes = declarations.iter().map(CodeUnit::fq_name).collect();
        let inventory =
            brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                &declarations,
            );
        let closed = build_java_usage_edges(
            &analyzer,
            &nodes,
            &inventory,
            &declarations.iter().collect::<Vec<_>>(),
            |_| true,
        )
        .unwrap();
        let rooted =
            build_rooted_java_usage_edges(&analyzer, &CancellationToken::new(), &nodes, |_| true)
                .unwrap()
                .resolve(
                    &analyzer,
                    &brokk_bifrost_core::cancellation::CancellationToken::new(),
                );
        let rows = |edges: &UsageEdges| {
            let mut rows = edges
                .unproven_sites
                .values()
                .flatten()
                .map(|site| {
                    (
                        site.path.to_string(),
                        site.name.clone(),
                        site.range.start_byte,
                    )
                })
                .collect::<Vec<_>>();
            rows.sort();
            rows
        };
        let closed_rows = rows(&closed);
        assert_eq!(closed_rows, rows(&rooted));
        for key in ["a.Ann.value", "b.Ann.value"] {
            assert!(
                closed.unproven_inbound.contains_key(key),
                "{key}: {:?}",
                closed.unproven_inbound
            );
        }
        assert!(
            closed_rows
                .iter()
                .any(|(path, name, _)| path.ends_with("Use.java") && name == "value"),
            "{closed_rows:?}"
        );
        assert!(
            !closed_rows
                .iter()
                .any(|(path, name, _)| path.ends_with("Money.java") && name == "value"),
            "{closed_rows:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#6942: scan_node recursion depth followed source nesting"
    )]
    fn java_scan_node_deep_parentheses_are_stack_safe() {
        let depth = 3000;
        let source = format!(
            "class Target {{ int run() {{ int value = {}0{}; Target ref = null; return value; }} }}",
            "(".repeat(depth),
            ")".repeat(depth)
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let mut wrappers = 0;
        brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "parenthesized_expression" {
                    wrappers += 1;
                }
                brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
            },
        );
        assert_eq!(wrappers, depth);
        eprintln!("scan_node: parsed {wrappers} parenthesized expressions");
        let project = InlineTestProject::with_language(Language::Java)
            .file("Target.java", &source)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let target = analyzer
            .get_definitions("Target")
            .into_iter()
            .find(CodeUnit::is_class)
            .unwrap();
        let spec = TargetSpec::from_target(&analyzer, &target).unwrap();
        let file = project.file("Target.java");
        std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(128 * 1024)
                .spawn_scoped(scope, || {
                    with_java_graph_source(&analyzer, |graph| {
                        let caches = OwnedReturnTypeCaches::new(analyzer.read_capability());
                        let outcome = extractor::scan_file_evidence(
                            &analyzer,
                            graph.token,
                            &graph,
                            &file,
                            &spec,
                            &caches.caches(),
                            &brokk_bifrost_core::cancellation::CancellationToken::new(),
                        );
                        let JavaFileEvidenceBuildOutcome::Complete(evidence) = outcome else {
                            panic!("scan did not complete");
                        };
                        assert!(
                            !evidence.hits.is_empty(),
                            "the reference after the nested expression must be visited"
                        );
                    });
                })
                .unwrap()
                .join()
                .unwrap();
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "65ea4f91bb3b: Java inverse references omitted physical copies that shared an FQN"
    )]
    fn java_type_reference_reaches_each_duplicate_source_copy() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "copy-one/api/Owner.java",
                "package api; public class Owner {}\n",
            )
            .file(
                "copy-two/api/Owner.java",
                "package api; public class Owner {}\n",
            )
            .file(
                "consumer/app/Consumer.java",
                "package app; import api.Owner; public class Consumer { Owner value; }\n",
            )
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let targets: Vec<_> = analyzer
            .get_definitions("api.Owner")
            .into_iter()
            .filter(CodeUnit::is_class)
            .collect();
        assert_eq!(2, targets.len());
        let candidates = analyzer
            .get_analyzed_files()
            .into_iter()
            .collect::<HashSet<_>>();
        let scan_scope = UsageScanScope::new(&candidates);

        for target in &targets {
            let outcome = JavaUsageGraphStrategy::new()
                .find_graph_usages(&analyzer, std::slice::from_ref(target), &scan_scope, 100)
                .into_fuzzy_result();
            let FuzzyResult::Success {
                hits_by_overload, ..
            } = &outcome
            else {
                panic!("expected complete Java type usages for {target:?}: {outcome:#?}");
            };
            let target_hits = hits_by_overload.get(target).unwrap_or_else(|| {
                panic!("missing hit bucket for {target:?}: {hits_by_overload:#?}")
            });
            assert!(
                target_hits
                    .iter()
                    .any(|hit| hit.kind == UsageHitKind::Reference
                        && hit.proof == UsageProof::Proven
                        && hit.snippet.contains("Owner value")),
                "each physical source copy must receive the proven FQ reference: {outcome:#?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4271: a Java comment in the argument list shifted inverse overload arity"
    )]
    fn java_inverse_receiver_overload_arity_ignores_comment_extra_node() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "app/Owner.java",
                "package app;\n\
                 class PairResult { void target() {} }\n\
                 class TripleResult { void target() {} }\n\
                 public class Owner {\n\
                     PairResult foo(Object a, Object b) { return null; }\n\
                     TripleResult foo(Object a, Object b, Object c) { return null; }\n\
                     void caller(Object a, Object b) { foo(a /* note */, b).target(); }\n\
                 }\n",
            )
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let target = analyzer
            .get_definitions("app.PairResult.target")
            .into_iter()
            .find(CodeUnit::is_function)
            .expect("two-argument overload result method");
        let three_argument_target = analyzer
            .get_definitions("app.TripleResult.target")
            .into_iter()
            .find(CodeUnit::is_function)
            .expect("three-argument overload result method");
        let caller = analyzer
            .get_definitions("app.Owner.caller")
            .into_iter()
            .find(CodeUnit::is_function)
            .expect("caller method");
        let pair_fqn = target.fq_name();
        let triple_fqn = three_argument_target.fq_name();
        let caller_fqn = caller.fq_name();
        let graph = build_java_usage_edges(
            &analyzer,
            &HashSet::from_iter([pair_fqn.clone(), triple_fqn.clone(), caller_fqn]),
            &brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                analyzer.all_declarations().collect::<Vec<_>>().iter(),
            ),
            &analyzer
                .all_declarations()
                .collect::<Vec<_>>()
                .iter()
                .collect::<Vec<_>>(),
            |_| true,
        )
        .expect("Java inverse usage graph");
        assert!(
            graph.edges.keys().any(|(_, callee)| callee == &pair_fqn),
            "the commented two-argument call must resolve through PairResult"
        );
        assert!(
            !graph.edges.keys().any(|(_, callee)| callee == &triple_fqn),
            "the commented two-argument call must not resolve through TripleResult"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10089: the inverse graph typed receivers of creations with no applicable constructor"
    )]
    fn java_inverse_receiver_skips_erroneous_creations() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "app/Counter.java",
                "package app;\n\
                 public class Counter {\n\
                     public Counter(int n) {}\n\
                     public void foo() {}\n\
                     public Counter self() { return this; }\n\
                 }\n",
            )
            .file(
                "app/Callers.java",
                "package app;\n\
                 public class Callers {\n\
                     void refused() { new Counter(true).foo(); }\n\
                     void refusedChain() { new Counter(true).self().foo(); }\n\
                     void refusedVar() { var c = new Counter(true); c.foo(); }\n\
                     void valid() { new Counter(1).foo(); }\n\
                     void validChain() { new Counter(1).self().foo(); }\n\
                 }\n",
            )
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let fqn = |name: &str| {
            analyzer
                .get_definitions(name)
                .into_iter()
                .find(CodeUnit::is_function)
                .unwrap_or_else(|| panic!("fixture declares {name}"))
                .fq_name()
        };
        let foo = fqn("app.Counter.foo");
        let mut interesting = HashSet::from_iter([foo.clone()]);
        for caller in [
            "refused",
            "refusedChain",
            "refusedVar",
            "valid",
            "validChain",
        ] {
            interesting.insert(fqn(&format!("app.Callers.{caller}")));
        }
        let graph = build_java_usage_edges(
            &analyzer,
            &interesting,
            &brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                analyzer.all_declarations().collect::<Vec<_>>().iter(),
            ),
            &analyzer
                .all_declarations()
                .collect::<Vec<_>>()
                .iter()
                .collect::<Vec<_>>(),
            |_| true,
        )
        .expect("Java inverse usage graph");
        let mut callers = graph
            .edges
            .keys()
            .filter(|(_, callee)| callee == &foo)
            .map(|(caller, _)| caller.rsplit('.').next().unwrap().to_owned())
            .collect::<Vec<_>>();
        callers.sort();
        assert_eq!(callers, ["valid", "validChain"]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22081: an expression selector's nested type counted as a member reference"
    )]
    fn java_selector_type_prefix_counts_as_type_reference() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "app/B.java",
                "package app;\n\
                 public class B { public static class Inner { public static int m() { return 1; } } }\n",
            )
            .file(
                "app/Use.java",
                "package app;\n\
                 public class Use { int call() { return B.Inner.m(); } }\n",
            )
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let declarations = analyzer.all_declarations().collect::<Vec<_>>();
        let nodes = declarations
            .iter()
            .filter(|unit| unit.is_class() || unit.is_function())
            .map(CodeUnit::fq_name)
            .collect::<HashSet<_>>();
        let weights = build_java_usage_edge_weights(
            &analyzer,
            &nodes,
            &brokk_bifrost_core::analyzer::usages::inverted_edges::declaration_kind_index(
                declarations.iter(),
            ),
            &declarations.iter().collect::<Vec<_>>(),
            |_| true,
        )
        .expect("Java usage edge weights");
        let counts = weights
            .edges
            .get(&("app.Use.call".to_string(), "app.B.Inner".to_string()))
            .unwrap_or_else(|| panic!("selector edge to B.Inner: {:?}", weights.edges));
        assert_eq!(
            (counts.types, counts.members, counts.calls, counts.other),
            (1, 0, 0, 0),
            "{counts:?}"
        );
    }

    #[test]
    fn java_path_scoped_method_scan_reuses_answers_without_global_descendant_index() {
        const CANDIDATE_COUNT: usize = 24;
        const UNRELATED_COUNT: usize = 64;

        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        ProjectFile::new(root.clone(), "Service.java")
            .write("package api; public class Service { public void run() {} }\n")
            .expect("write Java target");
        let mut candidates = HashSet::default();
        for index in 0..CANDIDATE_COUNT {
            let file = ProjectFile::new(root.clone(), format!("Consumer{index}.java"));
            file.write(format!(
                "package app; import api.Service;\n\
                 class Consumer{index} {{\n\
                     Service service = new Service();\n\
                     void call() {{ service.run(); }}\n\
                 }}\n"
            ))
            .expect("write Java consumer");
            candidates.insert(file);
        }
        for index in 0..UNRELATED_COUNT {
            let file = ProjectFile::new(root.clone(), format!("Unrelated{index}.java"));
            file.write(format!(
                "package unrelated;\n\
                 class Other{index} {{}}\n\
                 class Unrelated{index} {{ Other{index} value; }}\n"
            ))
            .expect("write unrelated Java candidate");
            candidates.insert(file);
        }
        let analyzer = JavaAnalyzer::from_project(TestProject::new(root, Language::Java));
        let target = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.fq_name() == "api.Service.run")
            .expect("fixture declares Service.run");
        let scope = UsageScanScope::new(&candidates);
        analyzer.reset_hierarchy_query_counts_for_test();
        let before = analyzer.relational_batch_reader_checkouts_for_test();

        let outcome = JavaUsageGraphStrategy::new()
            .find_graph_usages(&analyzer, std::slice::from_ref(&target), &scope, 1000)
            .into_fuzzy_result();

        let reader_checkouts = analyzer.relational_batch_reader_checkouts_for_test() - before;
        assert_eq!(
            analyzer.hierarchy_bulk_hydration_count_for_test(),
            0,
            "a path-scoped method scan must not build the workspace descendant index"
        );
        assert!(
            outcome.all_hits_including_imports().len() >= CANDIDATE_COUNT,
            "every candidate must retain its structured type reference: {outcome:?}"
        );
        assert!(
            reader_checkouts < CANDIDATE_COUNT,
            "one path-scoped query must skip ASTs without the target terminal and reuse converged answers for relevant files: {reader_checkouts} reader checkouts for {} candidates",
            CANDIDATE_COUNT + UNRELATED_COUNT,
        );
    }
}

#[cfg(test)]
mod return_cache_read_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::{ReadKey, capture_query_reads};
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::project_reads::ReadCapability;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisOutcome;
    use brokk_bifrost_jvm::java::graph::extractor::ReturnTypeCaches;
    use brokk_bifrost_jvm::java::graph::return_type::{
        JavaReturnTypeContext, method_return_type_for_owner_fqn,
    };
    use brokk_bifrost_jvm::java::graph_support::JavaSource;

    // The selector already owns its method declaration, as a converged
    // relational frontier does. Selecting it must not incidentally record the
    // return-facts file and mask a missing memo replay.
    struct SelectedMethod<'a> {
        java: &'a JavaAnalyzer,
        frontier: &'a dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier,
        method: CodeUnit,
        file: &'a ProjectFile,
        root: tree_sitter::Node<'a>,
        caches: ReturnTypeCaches<'a>,
    }
    impl JavaReturnTypeContext for SelectedMethod<'_> {
        fn read_capability(&self) -> &ReadCapability {
            self.caches.reads
        }
        fn java(&self) -> &dyn JavaSource {
            self.java
        }
        fn relational_definitions(
            &self,
        ) -> &dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier {
            self.frontier
        }
        fn call_answering_units(&self, owner: &str, name: &str, arity: usize) -> Vec<CodeUnit> {
            assert_eq!((owner, name, arity), ("lib.Factory", "make", 0));
            vec![self.method.clone()]
        }
        fn file(&self) -> &ProjectFile {
            self.file
        }
        fn source(&self) -> &str {
            "package app; class Caller {}"
        }
        fn root(&self) -> tree_sitter::Node<'_> {
            self.root
        }
        fn method_return_cache(&self) -> &MethodReturnCache {
            self.caches.method_return
        }
        fn method_anonymous_return_cache(&self) -> &MethodAnonymousReturnCache {
            self.caches.method_anonymous_return
        }
        fn file_return_cache(&self) -> &FileReturnCache {
            self.caches.file_return
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7496: Java return-type hits lost the other file's source-fact reads"
    )]
    fn return_type_hits_replay_cross_file_inputs() {
        let project = crate::inline_project::InlineTestProject::with_language(Language::Java)
            .file(
                "lib/Factory.java",
                "package lib; class Factory { static class Product {} static Product make() { return null; } }",
            )
            .file("app/Caller.java", "package app; class Caller {}")
            .build();
        let java = JavaAnalyzer::new(project.project_arc());
        let method = java
            .all_declarations()
            .find(|unit| unit.is_function() && unit.identifier() == "make")
            .unwrap();
        let file = project.file("app/Caller.java");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse("package app; class Caller {}", None).unwrap();
        let owner = OwnedReturnTypeCaches::new(java.read_capability());
        with_java_graph_source(&java, |graph| {
            let context = SelectedMethod {
                java: &java,
                frontier: graph.relational_definitions,
                method: method.clone(),
                file: &file,
                root: tree.root_node(),
                caches: owner.caches(),
            };
            let read = |context: &SelectedMethod<'_>| {
                let result = method_return_type_for_owner_fqn(
                    "lib.Factory",
                    graph.token,
                    "make",
                    0,
                    context,
                );
                assert_eq!(
                    result,
                    ReceiverAnalysisOutcome::Precise(vec!["lib.Factory.Product".to_owned()])
                );
            };
            read(&context);
            let (_, method_reads) = capture_query_reads(&java, || read(&context));
            // A fresh method memo forces the independently warm file-facts
            // memo to supply its own receipt in the next capture.
            let method_cache = MethodReturnCache::default();
            let anonymous_cache = MethodAnonymousReturnCache::default();
            let context = SelectedMethod {
                caches: ReturnTypeCaches {
                    reads: context.caches.reads,
                    method_return: &method_cache,
                    method_anonymous_return: &anonymous_cache,
                    file_return: context.caches.file_return,
                },
                ..context
            };
            let (_, file_reads) = capture_query_reads(&java, || read(&context));
            for reads in [method_reads, file_reads] {
                assert_eq!(reads.unattributed_reads(), 0, "{reads:?}");
                assert!(
                    reads.keys().iter().any(|key| matches!(key,
                        ReadKey::File { rel_path, .. } if rel_path.as_ref() == "lib/Factory.java"
                    )),
                    "each warm return projection must replay its file: {reads:?}"
                );
            }
        });
    }
}

#[cfg(test)]
mod selected_view_admission_tests {
    use crate::analyzer::JavaAnalyzer;
    use crate::analyzer::usages::java_graph::*;
    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;
    use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex};

    const CONSUMER: &str = "class Consumer { Target value; }\n";

    fn fixture() -> (BuiltInlineTestProject, JavaAnalyzer, CodeUnit) {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Target.java", "class Target {}\n")
            .file("Consumer.java", CONSUMER)
            .build();
        let analyzer = JavaAnalyzer::from_project(project.project().clone());
        let target = analyzer
            .get_definitions("Target")
            .into_iter()
            .find(CodeUnit::is_class)
            .expect("target class");
        (project, analyzer, target)
    }

    fn scan(
        analyzer: &JavaAnalyzer,
        target: &CodeUnit,
        file: &ProjectFile,
    ) -> JavaFileEvidenceBuildOutcome {
        let spec = TargetSpec::from_target(analyzer, target).expect("target spec");
        with_java_graph_source(analyzer, |graph| {
            let caches = OwnedReturnTypeCaches::new(analyzer.read_capability());
            extractor::scan_file_evidence(
                analyzer,
                graph.token,
                &graph,
                file,
                &spec,
                &caches.caches(),
                &brokk_bifrost_core::cancellation::CancellationToken::new(),
            )
        })
    }

    #[test]
    fn an_admitted_path_with_the_indexed_blob_completes() {
        let (project, analyzer, target) = fixture();
        let outcome = scan(&analyzer, &target, &project.file("Consumer.java"));
        let JavaFileEvidenceBuildOutcome::Complete(evidence) = outcome else {
            panic!("expected complete evidence: {outcome:?}");
        };
        assert!(!evidence.hits.is_empty(), "{evidence:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: a retained indexed source admitted a path the selected view no longer serves"
    )]
    fn a_stale_indexed_source_cannot_admit_a_refused_or_changed_path() {
        let (project, analyzer, target) = fixture();
        let consumer = project.file("Consumer.java");
        assert!(analyzer.indexed_source(&consumer).is_some());

        // The view serves different bytes than the generation indexed.
        std::fs::write(consumer.abs_path(), "class Consumer { Target other; }\n")
            .expect("rewrite consumer");
        assert!(analyzer.indexed_source(&consumer).is_some());
        assert!(matches!(
            scan(&analyzer, &target, &consumer),
            JavaFileEvidenceBuildOutcome::Omitted(JavaFileEvidenceOmission::SourceRead)
        ));

        // The view no longer serves the path at all.
        std::fs::remove_file(consumer.abs_path()).expect("remove consumer");
        assert!(analyzer.indexed_source(&consumer).is_some());
        assert!(matches!(
            scan(&analyzer, &target, &consumer),
            JavaFileEvidenceBuildOutcome::Omitted(JavaFileEvidenceOmission::SourceRead)
        ));
    }

    #[test]
    fn an_admitted_path_the_generation_never_indexed_is_a_store_provider_omission() {
        let (project, analyzer, target) = fixture();
        let late = project.file("Late.java");
        late.write(CONSUMER).expect("late file");
        assert!(analyzer.indexed_blob_oid(&late).is_none());
        assert!(matches!(
            scan(&analyzer, &target, &late),
            JavaFileEvidenceBuildOutcome::Omitted(JavaFileEvidenceOmission::StoreProvider)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14869: a warm Java evidence hit published a path the selected view no longer admits"
    )]
    fn a_warm_evidence_hit_cannot_publish_a_path_the_view_refuses() {
        let (project, analyzer, target) = fixture();
        let candidates = analyzer
            .get_analyzed_files()
            .into_iter()
            .collect::<HashSet<_>>();
        let scan_scope = UsageScanScope::new(&candidates);
        let find = || {
            JavaUsageGraphStrategy::new()
                .find_graph_usages(&analyzer, std::slice::from_ref(&target), &scan_scope, 100)
                .into_fuzzy_result()
        };

        let first = find();
        assert!(matches!(first, FuzzyResult::Success { .. }), "{first:#?}");

        std::fs::remove_file(project.file("Consumer.java").abs_path()).expect("remove consumer");
        let second = find();
        assert!(
            !matches!(second, FuzzyResult::Success { .. }),
            "a file the view refuses must not be answered from the warm entry: {second:#?}"
        );
    }
}
