//! Test-support native JVM forward usage over selected inverse references.

use brokk_bifrost_analysis::analyzer::usages::native_result::{
    NativeUsageAdmission, NativeUsageDiagnostics, NativeUsageFile, NativeUsagePending,
    NativeUsageProjection, NativeUsageSite, project_pending_files, unique_targets,
};

use std::ops::ControlFlow;

use super::reverse_hooks::{
    JavaReverseHooks, JvmReverseLanguageHooks, KotlinReverseHooks, ScalaReverseHooks,
    jvm_target_analyzer,
};
use super::selected_reverse::JvmSelectedReverseOutcome;
use super::selected_reverse::jvm_selected_inverse_detailed_for;

use brokk_bifrost_analysis::analyzer::store::resolution_operation::reverse::selected_reverse_reference_file;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_core::analyzer::usages::outcome::GraphUsageOutcome;

use brokk_bifrost_core::analyzer::usages::model::FuzzyResult;

use brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer;

use brokk_bifrost_core::analyzer::usages::model::UsageAnalysisDiagnostic;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::usages::scan_scope::UsageScanScope;
use brokk_bifrost_core::hash::HashSet;

/// Native JVM forward-usage discovery, parameterized by a language's
/// reverse hooks (constructor presentation). This remains test-support
/// only until the JVM consumer cutover is approved.
#[derive(Default)]
pub struct JvmNativeUsageStrategy<H: JvmReverseLanguageHooks + Default> {
    hooks: H,
}

/// Pre-cutover Java strategy: the generic JVM strategy over Java hooks.
pub type JavaNativeUsageStrategy = JvmNativeUsageStrategy<JavaReverseHooks>;

/// Pre-cutover Kotlin strategy: the generic JVM strategy over Kotlin hooks.
pub type KotlinNativeUsageStrategy = JvmNativeUsageStrategy<KotlinReverseHooks>;

/// Pre-cutover Scala strategy: the generic JVM strategy over Scala hooks.
pub type ScalaNativeUsageStrategy = JvmNativeUsageStrategy<ScalaReverseHooks>;

impl<H: JvmReverseLanguageHooks + Default> JvmNativeUsageStrategy<H> {
    pub fn new() -> Self {
        Self {
            hooks: H::default(),
        }
    }

    fn diagnostics(&self) -> NativeUsageDiagnostics {
        NativeUsageDiagnostics {
            strategy: self.hooks.strategy_label(),
            cancelled_reason: self.hooks.cancelled_reason(),
        }
    }
}

impl<H: JvmReverseLanguageHooks + Default> GraphUsageAnalyzer for JvmNativeUsageStrategy<H> {
    fn proof_authority(&self) -> brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority {
        brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority::Native
    }

    fn find_graph_usages(
        &self,
        analyzer: &dyn IAnalyzer,
        overloads: &[CodeUnit],
        scan_scope: &UsageScanScope<'_>,
        max_usages: usize,
    ) -> GraphUsageOutcome {
        let Some(primary) = overloads.first() else {
            return GraphUsageOutcome::Resolved(FuzzyResult::empty_success());
        };
        let diagnostics = self.diagnostics();
        let Some(target_analyzer) = jvm_target_analyzer(analyzer, primary) else {
            return diagnostics.failure(
                primary,
                "native_resolution_unavailable",
                format!(
                    "selected {} analyzer is unavailable",
                    self.hooks.language_label()
                ),
            );
        };
        let cancellation = scan_scope.cancellation().cloned().unwrap_or_default();
        let targets = unique_targets(overloads);
        let mut pending = NativeUsagePending::new(&targets);
        let constructor_targets = overloads
            .iter()
            .filter(|target| self.hooks.is_constructor_target(target_analyzer, target))
            .cloned()
            .collect::<HashSet<_>>();
        let mut projection = JvmUsageProjection {
            analyzer,
            target_analyzer,
            constructor_targets: &constructor_targets,
            primary,
            diagnostics: &diagnostics,
        };
        for (target_index, target) in targets.iter().enumerate() {
            if cancellation.is_cancelled() {
                return diagnostics.cancelled(primary);
            }
            let answer = match jvm_selected_inverse_detailed_for(
                analyzer,
                target_analyzer,
                target,
                &cancellation,
            ) {
                JvmSelectedReverseOutcome::Ready(answer) => answer,
                JvmSelectedReverseOutcome::Unavailable(reason)
                | JvmSelectedReverseOutcome::TargetUncovered(reason) => {
                    return diagnostics.failure(primary, "native_resolution_unavailable", reason);
                }
                JvmSelectedReverseOutcome::Stale(reason) => {
                    return diagnostics.failure(primary, "stale_selected_source", reason);
                }
                JvmSelectedReverseOutcome::Cancelled => return diagnostics.cancelled(primary),
                JvmSelectedReverseOutcome::StoreError(reason) => {
                    return diagnostics.failure(primary, "native_store_error", reason);
                }
            };
            if let EdgeCompleteness::Incomplete { reasons } = &answer.edges.completeness {
                pending.diagnostics.push(diagnostics.diagnostic(
                    target,
                    "native_reference_inventory_incomplete",
                    format!(
                        "selected {} reference inventory is incomplete: {reasons:?}",
                        if brokk_bifrost_core::analyzer::common::language_for_target(target)
                            == brokk_bifrost_core::analyzer::model::Language::Java
                        {
                            "Java"
                        } else {
                            "JVM"
                        }
                    ),
                ));
            }
            if answer.peer_language_inventory_open {
                let (kind, reason) = if brokk_bifrost_core::analyzer::common::language_for_target(
                    target,
                ) == brokk_bifrost_core::analyzer::model::Language::Java
                {
                    (
                        "native_java_peer_languages_omitted",
                        "native Java inverse references cover Java files only; selected Kotlin or Scala source can name this Java target",
                    )
                } else {
                    (
                        "native_jvm_peer_languages_open",
                        "selected peer JVM source can name this target; peer-language absence remains open",
                    )
                };
                pending
                    .diagnostics
                    .push(diagnostics.diagnostic(target, kind, reason.into()));
            }
            let edges = answer.edges.edges;
            if let ControlFlow::Break(()) = pending.queue_target_edges::<JvmUsageProjection<'_>>(
                target_index,
                edges,
                scan_scope,
                &cancellation,
            ) {
                return diagnostics.cancelled(primary);
            }
        }
        match project_pending_files(
            &mut projection,
            pending,
            scan_scope,
            max_usages,
            &cancellation,
        ) {
            Ok(Some(result)) => GraphUsageOutcome::Resolved(result),
            Ok(None) => diagnostics.cancelled(primary),
            Err(diagnostic) => GraphUsageOutcome::TerminalFailure(diagnostic),
        }
    }
}

struct JvmUsageProjection<'a> {
    analyzer: &'a dyn IAnalyzer,
    target_analyzer: &'a dyn IAnalyzer,
    constructor_targets: &'a HashSet<CodeUnit>,
    primary: &'a CodeUnit,
    diagnostics: &'a NativeUsageDiagnostics,
}

impl<'a> NativeUsageProjection for JvmUsageProjection<'a> {
    type Context = Option<
        brokk_bifrost_analysis::analyzer::structural::reference_edges::ReferenceSiteClassifier<'a>,
    >;
    type Error = UsageAnalysisDiagnostic;

    fn load_file(
        &mut self,
        file: &ProjectFile,
        _pending: &[NativeUsageSite],
    ) -> Result<NativeUsageFile<Self::Context>, Self::Error> {
        let projection = selected_reverse_reference_file(self.analyzer, self.target_analyzer, file)
            .map_err(|error| {
                self.diagnostics.diagnostic(
                    self.primary,
                    "stale_selected_source",
                    error.to_string(),
                )
            })?;
        Ok(NativeUsageFile {
            source: projection.source,
            line_starts: projection.state.line_starts,
            context: projection.state.classifier,
        })
    }

    fn presentation(
        &mut self,
        _file: &ProjectFile,
        loaded: &NativeUsageFile<Self::Context>,
        target: &CodeUnit,
        site: &mut NativeUsageSite,
    ) -> Result<NativeUsageAdmission, Self::Error> {
        if self.constructor_targets.contains(target)
            && let Some(range) = loaded.context.as_ref().and_then(|classifier| {
                classifier
                    .call_range_containing_reference(site.hit.start_offset, site.hit.end_offset)
            })
        {
            site.hit.line = range.start_line;
            site.hit.start_offset = range.start_byte;
            site.hit.end_offset = range.end_byte;
        }
        Ok(NativeUsageAdmission::Retain)
    }
}
