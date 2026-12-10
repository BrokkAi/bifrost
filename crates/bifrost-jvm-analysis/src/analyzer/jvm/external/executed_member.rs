use super::*;
use crate::analyzer::java::JavaAnalyzer;
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::{
    ExactReceiverDispatch, ExecutedExternalMember, ExecutedMemberFailure,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    SemanticProviderError, SemanticRequest, UnmaterializedExternalTarget,
};
use brokk_bifrost_core::analyzer::model::ProjectFile;

impl ExactReceiverDispatch for JavaAnalyzer {
    fn ordinary_construction(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        content: brokk_bifrost_analysis::analyzer::semantic::ContentIdentity,
        span: brokk_bifrost_analysis::analyzer::semantic::SourceSpan,
        request: &mut SemanticRequest<'_>,
    ) -> Result<bool, SemanticProviderError> {
        use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryScope};
        use brokk_bifrost_jvm::java::graph_support::JavaSource;
        if request.cancellation.is_cancelled() {
            return Ok(false);
        }
        let scope = AnalyzerQueryScope::with_cancellation(analyzer, request.cancellation);
        let Some(prepared) = JavaSource::prepared_syntax(self, scope.token(), file) else {
            return Ok(false);
        };
        let actual =
            brokk_bifrost_analysis::analyzer::semantic::ContentIdentity::from_source_digest(
                StableDigest::from_array(prepared.source_sha256()),
                prepared.dialect().language(),
                prepared.parse_variant(),
            );
        if actual != content || request.cancellation.is_cancelled() {
            return Ok(false);
        }
        let Some(node) = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)
        else {
            return Ok(false);
        };
        if node.kind() != "object_creation_expression" {
            return Ok(false);
        }
        let mut cursor = node.walk();
        Ok(!node
            .named_children(&mut cursor)
            .any(|child| child.kind() == "class_body"))
    }

    fn executed_external_member(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        exact_class_fqn: &str,
        target: &UnmaterializedExternalTarget,
        request: &mut SemanticRequest<'_>,
    ) -> Result<Result<ExecutedExternalMember, ExecutedMemberFailure>, SemanticProviderError> {
        if request.cancellation.is_cancelled() {
            return Err(SemanticProviderError::internal(
                "exact receiver dispatch cancelled",
            ));
        }
        let scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_read_incompleteness_with_cancellation(
                analyzer,
                request.cancellation,
            );
        let result = (|| {
            let snapshot = analyzer
                .active_semantic_model_snapshot()
                .ok_or(ExecutedMemberFailure::RouteUnproven)?;
            let packs = ConsumedJvmModels::from_snapshot(analyzer, &snapshot)
                .ok_or(ExecutedMemberFailure::RouteUnproven)?;
            let selected_home = match self.selected_jdk_home_for_file(file) {
                Ok(home) => Some(home),
                Err(brokk_bifrost_core::analyzer::config::JvmSourceToolchainSelectionOpen::MissingBinding) => None,
                Err(brokk_bifrost_core::analyzer::config::JvmSourceToolchainSelectionOpen::ConflictingBindings) => return Err(ExecutedMemberFailure::RouteUnproven),
            };
            let recorder = QueryGapRecorder::new(self);
            let (surface, selected_jdk_artifact) = java_invocation_surface(
                self,
                analyzer,
                file,
                &snapshot,
                packs,
                selected_home,
                &recorder,
            )
            .ok_or(ExecutedMemberFailure::RouteUnproven)?;
            let package = self.package_name_of(file).unwrap_or_default();
            let hit: ExplicitImportHit = surface
                .resolve_qualified_name(&recorder, exact_class_fqn, &package)
                .ok_or(ExecutedMemberFailure::RouteUnproven)?
                .into();
            inherited_invocation::executed_member(
                &surface,
                &recorder,
                &hit,
                target,
                &package,
                selected_jdk_artifact,
                Some(request.cancellation),
            )
        })();
        let reasons = scope.captured_read_incompleteness();
        if request.cancellation.is_cancelled()
            || reasons.iter().any(|reason| reason.is_execution_dependent())
        {
            return Err(SemanticProviderError::internal(
                "exact receiver dispatch stopped",
            ));
        }
        // A deterministic limit refuses this optional refinement; its stable
        // read receipt may still be replayed by the request-local memo.
        if reasons.iter().any(|reason| {
            matches!(
                reason.base_cause(),
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped { .. }
            )
        }) {
            return Ok(Err(ExecutedMemberFailure::RouteUnproven));
        }
        Ok(result)
    }
}
