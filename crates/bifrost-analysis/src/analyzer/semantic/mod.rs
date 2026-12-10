// Preserve explicit engine visibility when an overlay shadows a public glob.
#![allow(hidden_glob_reexports)]
// Boundary-visible child modules keep their qualified paths when short names collide.
#![allow(ambiguous_glob_reexports)]
// ProcedureHandle keys hash immutable identity; the artifact charge is only
// mutable accounting state and is excluded from equality and hashing.
#![allow(clippy::mutable_key_type)]

//! Language-neutral executable semantics and adapter contracts.

pub use brokk_bifrost_semantic::analyzer::semantic::common;
pub use brokk_bifrost_semantic::analyzer::semantic::*;
/// Implement the public semantic-provider lifecycle by forwarding to one
/// stateless language lowerer through the analyzer's shared tree-sitter core.
/// Keeping this pair together prevents each lifecycle addition from requiring
/// another copy in every language adapter.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_program_semantics_provider {
    ($analyzer:ty, |$context:ident| $lowerer:expr) => {
        impl $crate::analyzer::semantic::ProgramSemanticsProvider for $analyzer {
            fn lowering_identity(&self) -> Option<$crate::analyzer::semantic::service::SemanticAdapterIdentity> {
                let $context = self;
                let lowerer = $lowerer;
                Some($crate::analyzer::semantic::service::ProgramSemanticsLowerer::identity(&lowerer))
            }
            fn selected_blob_key(
                &self,
                file: &$crate::analyzer::ProjectFile,
            ) -> $crate::analyzer::semantic::SelectedBlobKey {
                self.inner.selected_blob_key(file)
            }
            fn parse_time_semantic_lowerer(
                &self,
            ) -> Option<$crate::analyzer::semantic::service::ParseTimeSemanticLowerer> {
                $crate::analyzer::tree_sitter_analyzer::LanguageAdapter::parse_time_semantic_lowerer(
                    self.inner.adapter(),
                )
            }
            fn indexed_files_for_semantic_ir(
                &self,
            ) -> Vec<$crate::analyzer::ProjectFile> {
                self.inner.indexed_files_for_semantic_ir()
            }
            fn mark_semantic_ir_ensured(&self) {
                self.inner.mark_semantic_ir_ensured()
            }
            fn semantic_ir_warm_view_identity(
                &self,
            ) -> Option<(
                std::sync::Weak<dyn std::any::Any + Send + Sync>,
                $crate::analyzer::semantic::StableDigest,
            )> {
                self.inner.semantic_ir_warm_view_identity()
            }
            fn semantic_syntax(
                &self,
                file: &$crate::analyzer::ProjectFile,
                max_source_bytes: usize,
                cancellation: &brokk_bifrost_core::CancellationToken,
            ) -> Option<(
                $crate::analyzer::Oid,
                std::sync::Arc<
                    brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
                >,
            )> {
                let scope = $crate::analyzer::AnalyzerQueryScope::new(self);
                match self.inner.prepared_syntax_limited_cancellable(
                    brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope),
                    file,
                    max_source_bytes,
                    Some(cancellation),
                ) {
                    $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Available(
                        oid,
                        prepared,
                    ) => Some((oid, prepared)),
                    $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Exceeded(_)
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Stopped(_)
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Refused(_)
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Cancelled
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Unavailable => None,
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            fn lower_with_budget_for_test(
                &self,
                file: &$crate::analyzer::ProjectFile,
                budget: &$crate::analyzer::semantic::SemanticBudget,
                cancellation: &$crate::analyzer::semantic::CancellationToken,
            ) -> Result<
                $crate::analyzer::semantic::SemanticOutcome<
                    Vec<$crate::analyzer::semantic::ProcedureSemanticsParts>,
                >,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let $context = self;
                let lowerer = $lowerer;
                let scope = $crate::analyzer::AnalyzerQueryScope::new(self);
                let prepared = self.inner.prepared_syntax(
                    brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope), file,
                ).expect("test source is prepared");
                $crate::analyzer::semantic::service::ProgramSemanticsLowerer::lower(
                    &lowerer, file, &prepared, budget, cancellation, self.inner.analyzer_store().retention_budget(),
                )
            }
            fn capabilities(&self) -> $crate::analyzer::semantic::SemanticCapabilities {
                let $context = self;
                let lowerer = $lowerer;
                $crate::analyzer::semantic::service::ProgramSemanticsLowerer::capabilities(&lowerer)
            }

            fn procedure_inventory(
                &self,
                file: &$crate::analyzer::ProjectFile,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                Option<$crate::analyzer::semantic::SemanticProcedureInventory>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let $context = self;
                let lowerer = $lowerer;
                let scope = $crate::analyzer::AnalyzerQueryScope::new(self);
                let Some(prepared) = self.inner.prepared_syntax(
                    brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope),
                    file,
                ) else {
                    return Err($crate::analyzer::semantic::SemanticProviderError::internal(
                        "procedure inventory source is unavailable".to_owned(),
                    ));
                };
                $crate::analyzer::semantic::service::ProgramSemanticsLowerer::procedure_inventory(
                    &lowerer,
                    file,
                    &prepared,
                    request.budget,
                    request.cancellation,
                )
            }

            fn current_artifact_source(
                &self,
                file: &$crate::analyzer::ProjectFile,
                max_source_bytes: usize,
            ) -> Result<
                $crate::analyzer::semantic::SemanticArtifactSourceOutcome<$crate::analyzer::semantic::SemanticArtifactSourceSnapshot>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let $context = self;
                let lowerer = $lowerer;
                self.inner.current_semantic_artifact_source_with_lowerer(
                    &lowerer,
                    file,
                    max_source_bytes,
                )
            }

            fn storage_language_key_for_file(
                &self,
                file: &$crate::analyzer::ProjectFile,
            ) -> Option<$crate::analyzer::semantic::StorageLanguageKey> {
                Some(
                    $crate::analyzer::semantic::StorageLanguageKey::from_adapter(
                        $crate::analyzer::store::StoreLanguageAdapter::storage_language_key_for_file(
                            self.inner.adapter(),
                            file,
                        ),
                    ),
                )
            }

            fn materialize(
                &self,
                file: &$crate::analyzer::ProjectFile,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::SemanticOutcome<
                    std::sync::Arc<$crate::analyzer::semantic::SemanticArtifact>,
                >,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let $context = self;
                let lowerer = $lowerer;
                self.inner
                    .materialize_semantics_with_lowerer(&lowerer, file, request)
            }

            fn stored_semantic_ir_publication_read(
                &self,
                file: &$crate::analyzer::ProjectFile,
                subject: [u8; 32],
                source_byte_cap: Option<usize>,
                cancellation: &$crate::analyzer::semantic::CancellationToken,
            ) -> Result<$crate::analyzer::semantic::StoredSemanticIrRead, $crate::analyzer::semantic::SemanticProviderError> {
                $crate::analyzer::semantic::service::stored_semantic_ir_publication_read(
                    &self.inner, file,
                    |store, key| store.semantic_ir_head_observation(key).map(|head| (head, None::<()>)),
                    source_byte_cap, cancellation,
                ).map(|(read, _)| read)
            }

            fn stored_footprint_coverage(
                &self,
                procedure: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::FootprintAdmission,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_footprint_coverage(procedure, request)
            }
            fn stored_call_control_coverage(
                &self,
                procedure: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::FootprintAdmission,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_call_control_coverage(procedure, request)
            }

            fn stored_partial_flows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                key: &$crate::analyzer::semantic::SemanticArtifactKey,
                procedure: $crate::analyzer::semantic::ProcedureId,
            ) -> Result<
                Option<$crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_partial_flows(file, key, procedure)
            }

            fn has_complete_semantic_ir_rows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                key: &$crate::analyzer::semantic::SemanticArtifactKey,
            ) -> Result<bool, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.has_complete_semantic_ir_rows(file, key)
            }

            fn selected_procedure_handle(
                &self,
                file: &$crate::analyzer::ProjectFile,
                base: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<$crate::analyzer::semantic::SemanticOutcome<$crate::analyzer::semantic::service::SelectedProcedureHandle>, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.selected_procedure_handle(self, file, base, request)
            }

            fn selected_procedure_and_flows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                base: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<$crate::analyzer::semantic::service::CandidateProcedureOutcome<()>, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.selected_procedure_and_flows(self, file, base, request)
            }

            fn selected_candidate_alternate_flows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                procedure: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::SemanticOutcome<
                    Option<$crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
                >,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.selected_candidate_alternate_flows(self, file, procedure, request)
            }

            fn stored_candidate_macro_artifact(
                &self,
                file: &$crate::analyzer::ProjectFile,
                base: &$crate::analyzer::semantic::SemanticArtifact,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<$crate::analyzer::semantic::SemanticOutcome<Option<$crate::analyzer::semantic::StoredCandidateMacroArtifact>>, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.stored_candidate_macro_artifact(file, base, request)
            }

            fn stored_semantic_ir_procedure(
                &self,
                file: &$crate::analyzer::ProjectFile,
                key: &$crate::analyzer::semantic::SemanticArtifactKey,
                procedure: $crate::analyzer::semantic::ProcedureId,
            ) -> Result<
                Option<$crate::analyzer::semantic::ProcedureSemanticsParts>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_semantic_ir_procedure(file, key, procedure)
            }
        }
    };
    ($analyzer:ty, $lowerer:expr) => {
        impl $crate::analyzer::semantic::ProgramSemanticsProvider for $analyzer {
            fn lowering_identity(&self) -> Option<$crate::analyzer::semantic::service::SemanticAdapterIdentity> {
                let lowerer = $lowerer;
                Some($crate::analyzer::semantic::service::ProgramSemanticsLowerer::identity(&lowerer))
            }
            fn selected_blob_key(
                &self,
                file: &$crate::analyzer::ProjectFile,
            ) -> $crate::analyzer::semantic::SelectedBlobKey {
                self.inner.selected_blob_key(file)
            }
            fn parse_time_semantic_lowerer(
                &self,
            ) -> Option<$crate::analyzer::semantic::service::ParseTimeSemanticLowerer> {
                $crate::analyzer::tree_sitter_analyzer::LanguageAdapter::parse_time_semantic_lowerer(
                    self.inner.adapter(),
                )
            }
            fn indexed_files_for_semantic_ir(
                &self,
            ) -> Vec<$crate::analyzer::ProjectFile> {
                self.inner.indexed_files_for_semantic_ir()
            }
            fn mark_semantic_ir_ensured(&self) {
                self.inner.mark_semantic_ir_ensured()
            }
            fn semantic_ir_warm_view_identity(
                &self,
            ) -> Option<(
                std::sync::Weak<dyn std::any::Any + Send + Sync>,
                $crate::analyzer::semantic::StableDigest,
            )> {
                self.inner.semantic_ir_warm_view_identity()
            }
            fn semantic_syntax(
                &self,
                file: &$crate::analyzer::ProjectFile,
                max_source_bytes: usize,
                cancellation: &brokk_bifrost_core::CancellationToken,
            ) -> Option<(
                $crate::analyzer::Oid,
                std::sync::Arc<
                    brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
                >,
            )> {
                let scope = $crate::analyzer::AnalyzerQueryScope::new(self);
                match self.inner.prepared_syntax_limited_cancellable(
                    brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope),
                    file,
                    max_source_bytes,
                    Some(cancellation),
                ) {
                    $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Available(
                        oid,
                        prepared,
                    ) => Some((oid, prepared)),
                    $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Exceeded(_)
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Stopped(_)
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Refused(_)
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Cancelled
                    | $crate::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedOutcome::Unavailable => None,
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            fn lower_with_budget_for_test(
                &self,
                file: &$crate::analyzer::ProjectFile,
                budget: &$crate::analyzer::semantic::SemanticBudget,
                cancellation: &$crate::analyzer::semantic::CancellationToken,
            ) -> Result<
                $crate::analyzer::semantic::SemanticOutcome<
                    Vec<$crate::analyzer::semantic::ProcedureSemanticsParts>,
                >,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let lowerer = $lowerer;
                let scope = $crate::analyzer::AnalyzerQueryScope::new(self);
                let prepared = self.inner.prepared_syntax(
                    brokk_bifrost_core::analyzer::query_token::QueryScope::token(&scope), file,
                ).expect("test source is prepared");
                $crate::analyzer::semantic::service::ProgramSemanticsLowerer::lower(
                    &lowerer, file, &prepared, budget, cancellation, self.inner.analyzer_store().retention_budget(),
                )
            }
            fn capabilities(&self) -> $crate::analyzer::semantic::SemanticCapabilities {
                let lowerer = $lowerer;
                $crate::analyzer::semantic::service::ProgramSemanticsLowerer::capabilities(&lowerer)
            }

            fn current_artifact_source(
                &self,
                file: &$crate::analyzer::ProjectFile,
                max_source_bytes: usize,
            ) -> Result<
                $crate::analyzer::semantic::SemanticArtifactSourceOutcome<$crate::analyzer::semantic::SemanticArtifactSourceSnapshot>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let lowerer = $lowerer;
                self.inner.current_semantic_artifact_source_with_lowerer(
                    &lowerer,
                    file,
                    max_source_bytes,
                )
            }

            fn storage_language_key_for_file(
                &self,
                file: &$crate::analyzer::ProjectFile,
            ) -> Option<$crate::analyzer::semantic::StorageLanguageKey> {
                Some(
                    $crate::analyzer::semantic::StorageLanguageKey::from_adapter(
                        $crate::analyzer::store::StoreLanguageAdapter::storage_language_key_for_file(
                            self.inner.adapter(),
                            file,
                        ),
                    ),
                )
            }

            fn materialize(
                &self,
                file: &$crate::analyzer::ProjectFile,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::SemanticOutcome<
                    std::sync::Arc<$crate::analyzer::semantic::SemanticArtifact>,
                >,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                let lowerer = $lowerer;
                self.inner
                    .materialize_semantics_with_lowerer(&lowerer, file, request)
            }

            fn stored_semantic_ir_publication_read(
                &self,
                file: &$crate::analyzer::ProjectFile,
                subject: [u8; 32],
                source_byte_cap: Option<usize>,
                cancellation: &$crate::analyzer::semantic::CancellationToken,
            ) -> Result<$crate::analyzer::semantic::StoredSemanticIrRead, $crate::analyzer::semantic::SemanticProviderError> {
                $crate::analyzer::semantic::service::stored_semantic_ir_publication_read(
                    &self.inner, file,
                    |store, key| store.semantic_ir_head_observation(key).map(|head| (head, None::<()>)),
                    source_byte_cap, cancellation,
                ).map(|(read, _)| read)
            }

            fn stored_footprint_coverage(
                &self,
                procedure: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::FootprintAdmission,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_footprint_coverage(procedure, request)
            }
            fn stored_call_control_coverage(
                &self,
                procedure: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::FootprintAdmission,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_call_control_coverage(procedure, request)
            }

            fn stored_partial_flows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                key: &$crate::analyzer::semantic::SemanticArtifactKey,
                procedure: $crate::analyzer::semantic::ProcedureId,
            ) -> Result<
                Option<$crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_partial_flows(file, key, procedure)
            }

            fn has_complete_semantic_ir_rows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                key: &$crate::analyzer::semantic::SemanticArtifactKey,
            ) -> Result<bool, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.has_complete_semantic_ir_rows(file, key)
            }

            fn selected_procedure_handle(
                &self,
                file: &$crate::analyzer::ProjectFile,
                base: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<$crate::analyzer::semantic::SemanticOutcome<$crate::analyzer::semantic::service::SelectedProcedureHandle>, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.selected_procedure_handle(self, file, base, request)
            }

            fn selected_procedure_and_flows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                base: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<$crate::analyzer::semantic::service::CandidateProcedureOutcome<()>, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.selected_procedure_and_flows(self, file, base, request)
            }

            fn selected_candidate_alternate_flows(
                &self,
                file: &$crate::analyzer::ProjectFile,
                procedure: &$crate::analyzer::semantic::ProcedureHandle,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<
                $crate::analyzer::semantic::SemanticOutcome<
                    Option<$crate::analyzer::semantic::partial_flow::ProcedurePartialFlows>,
                >,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.selected_candidate_alternate_flows(self, file, procedure, request)
            }

            fn stored_candidate_macro_artifact(
                &self,
                file: &$crate::analyzer::ProjectFile,
                base: &$crate::analyzer::semantic::SemanticArtifact,
                request: &mut $crate::analyzer::semantic::SemanticRequest<'_>,
            ) -> Result<$crate::analyzer::semantic::SemanticOutcome<Option<$crate::analyzer::semantic::StoredCandidateMacroArtifact>>, $crate::analyzer::semantic::SemanticProviderError> {
                self.inner.stored_candidate_macro_artifact(file, base, request)
            }

            fn stored_semantic_ir_procedure(
                &self,
                file: &$crate::analyzer::ProjectFile,
                key: &$crate::analyzer::semantic::SemanticArtifactKey,
                procedure: $crate::analyzer::semantic::ProcedureId,
            ) -> Result<
                Option<$crate::analyzer::semantic::ProcedureSemanticsParts>,
                $crate::analyzer::semantic::SemanticProviderError,
            > {
                self.inner.stored_semantic_ir_procedure(file, key, procedure)
            }
        }
    };
}

#[doc(hidden)]
pub use crate::impl_program_semantics_provider;
pub mod cfg_algorithms;
pub mod handler_exhaustiveness;
pub mod icfg;
pub mod ids;
pub mod ir;
pub mod leases;
#[doc(hidden)]
pub mod lowering;
pub mod oracle;
pub mod partial_flow;
pub mod property_reaching;
pub mod receiver_passing;
pub mod render;
pub mod service;
pub mod statement_entries;
#[doc(hidden)]
pub mod structural_identity;
pub mod type_flow;
pub mod value_type_barriers;
pub mod workspace_oracle;
pub use crate::cancellation::CancellationToken;
pub use handler_exhaustiveness::*;
pub use icfg::*;
pub use receiver_passing::{
    DeclaredReceiver, DerefStep, ReceiverAdjustments, ReceiverOnlyRecord, ReceiverPassing,
    ReceiverPassingMode, UnknownReceiverPassing,
};

pub use oracle::*;
pub use service::semantic_artifact_retained_bytes;
pub use service::{FootprintAdmission, FootprintAdmissionRefusal};
#[cfg(any(test, feature = "test-support"))]
pub use service::{SemanticCacheRevivalCensus, SemanticMaterializationCensus};
pub use statement_entries::*;
pub use type_flow::{
    CallGuardOutcome, ClassAtom, ClassBodyMemberBinding, ClassHierarchy, ClassIdentity, ClassSeed,
    ConstructorResultEvidence, ConstructorResultOrigin, DispatchHint, DispatchHintCallSiteKey,
    DispatchHintSet, DispatchHints, DynamicFieldNameSet, DynamicFieldWrite, ExactResultProducer,
    ExternalMemberDeclaration, MemberAccessKind, MemberAccessQuery, MemberDeclaration,
    MemberLookup, MemberLookupHit, MemberReceiverQuery, NarrowingVerdict,
    NormalReturnTypeConstraint, SourceSite, SourceSiteKind, TypeFlowAdapter, UnknownReason,
    source_site_kind_tag, type_flow_adapter, validate_prepared_syntax_for_procedure,
};

pub use value_type_barriers::*;
pub use workspace_oracle::*;
pub mod local_value_origins;
pub use local_value_origins::*;

// Keep the oracle module distinct from the workspace implementation overlay.
pub use oracle::{dispatch, heap};
