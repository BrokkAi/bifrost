//! Inputs and opening contract for selected resolution operations.
use super::point_read::PointReadShare;
use super::publication::{ResolutionContentInput, ResolutionContentPublicationOutcome};
use super::selection::{SelectedResolutionContentMountRequest, SelectedResolutionLanguage};
use super::services::{
    RustDerefModelCapability, SelectedAnalyzerServices, SelectedClassificationModels,
    SelectedLanguageCallContextCapability, SelectedLanguageCallContextProducer,
    SelectedModelAuthority,
};
use crate::store_api::FullSelectedOperation;
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::selection::{
    SelectedResolutionFallbackReason, SelectedResolutionOverlayMask, SelectedResolutionStale,
    SelectedResolutionUnavailable, run_selected_resolution_legacy,
};
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId;
use brokk_bifrost_store_api::snapshot::{WorkspaceId, WorkspaceSnapshots};
use std::sync::Arc;
#[doc(hidden)]
pub enum SelectedMountInventoryOpenOutcome<'store> {
    Ready(Box<dyn crate::inventory::SelectedMountInventory + 'store>),
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
    Cancelled,
}

/// Exact selection inputs plus the live overlay authority captured before any
/// selected database read.
#[doc(hidden)]
pub struct SelectedResolutionOperationInput<'project, 'selection> {
    go_summaries_ready: bool,
    python_summaries_ready: bool,
    binary_operation_type_provider: Option<
        Arc<dyn crate::resolution::selected_type_reads::BinaryOperationTypeProvider + 'project>,
    >,
    project: &'project dyn Project,
    analyzer: Option<&'project dyn SelectedAnalyzerServices>,
    read_reuse: Option<&'project dyn ReadReuseRefusal>,
    rust_macro_invocation_services: Option<Arc<dyn SelectedAnalyzerServices + 'project>>,
    rust_deref_models: Option<RustDerefModelCapability<'project>>,
    language_call_context: Option<SelectedLanguageCallContextCapability<'project>>,
    analysis_generation: u64,
    workspace_id: &'selection WorkspaceId,
    snapshots: &'selection WorkspaceSnapshots,
    languages: &'selection [SelectedResolutionLanguage],
    overlay_masks: &'selection [SelectedResolutionOverlayMask],
    content_mounts: Vec<SelectedResolutionContentMountRequest>,
    explicit_model_authority: Option<Option<Arc<dyn SelectedModelAuthority + Send + Sync>>>,
    classification_models: Option<SelectedClassificationModels>,
    hierarchy_crosswalks: Option<Arc<dyn super::crosswalk::HierarchyCrosswalkShare + 'project>>,
    point_reads: Option<Arc<dyn PointReadShare + 'project>>,
    macro_frontier_reads: Option<Arc<dyn super::rust::SelectedMacroFrontierReads + 'project>>,
}

/// A worker recreates exactly the enclosing query's authority inputs.
/// Owned selection descriptors die with that query; project/analyzer remain borrowed.
#[doc(hidden)]
#[derive(Clone)]
pub struct CapturedSelectedResolutionInput<'project> {
    go_summaries_ready: bool,
    python_summaries_ready: bool,
    binary_operation_type_provider: Option<
        Arc<dyn crate::resolution::selected_type_reads::BinaryOperationTypeProvider + 'project>,
    >,
    project: &'project dyn Project,
    analyzer: Option<&'project dyn SelectedAnalyzerServices>,
    read_reuse: Option<&'project dyn ReadReuseRefusal>,
    rust_macro_invocation_services: Option<Arc<dyn SelectedAnalyzerServices + 'project>>,
    rust_deref_models: Option<RustDerefModelCapability<'project>>,
    language_call_context: Option<SelectedLanguageCallContextCapability<'project>>,
    analysis_generation: u64,
    workspace_id: WorkspaceId,
    snapshots: WorkspaceSnapshots,
    languages: Vec<SelectedResolutionLanguage>,
    overlay_masks: Vec<SelectedResolutionOverlayMask>,
    content_mounts: Vec<SelectedResolutionContentMountRequest>,
    explicit_model_authority: Option<Option<Arc<dyn SelectedModelAuthority + Send + Sync>>>,
    classification_models: Option<SelectedClassificationModels>,
    hierarchy_crosswalks: Option<Arc<dyn super::crosswalk::HierarchyCrosswalkShare + 'project>>,
    point_reads: Option<Arc<dyn PointReadShare + 'project>>,
    macro_frontier_reads: Option<Arc<dyn super::rust::SelectedMacroFrontierReads + 'project>>,
}

impl<'project> CapturedSelectedResolutionInput<'project> {
    #[doc(hidden)]
    pub fn capture(input: &SelectedResolutionOperationInput<'project, '_>) -> Self {
        Self {
            go_summaries_ready: input.go_summaries_ready,
            python_summaries_ready: input.python_summaries_ready,
            binary_operation_type_provider: input.binary_operation_type_provider.clone(),
            project: input.project,
            analyzer: input.analyzer,
            read_reuse: input.read_reuse,
            rust_macro_invocation_services: input.rust_macro_invocation_services.clone(),
            rust_deref_models: input.rust_deref_models.clone(),
            language_call_context: input.language_call_context.clone(),
            analysis_generation: input.analysis_generation,
            workspace_id: input.workspace_id.clone(),
            snapshots: input.snapshots.clone(),
            languages: input.languages.to_vec(),
            overlay_masks: input.overlay_masks.to_vec(),
            content_mounts: input.content_mounts.clone(),
            explicit_model_authority: input.explicit_model_authority.clone(),
            classification_models: input.classification_models.clone(),
            hierarchy_crosswalks: input.hierarchy_crosswalks.clone(),
            point_reads: input.point_reads.clone(),
            macro_frontier_reads: input.macro_frontier_reads.clone(),
        }
    }

    #[doc(hidden)]
    pub fn input(&self) -> SelectedResolutionOperationInput<'project, '_> {
        SelectedResolutionOperationInput {
            go_summaries_ready: self.go_summaries_ready,
            python_summaries_ready: self.python_summaries_ready,
            binary_operation_type_provider: self.binary_operation_type_provider.clone(),
            project: self.project,
            analyzer: self.analyzer,
            read_reuse: self.read_reuse,
            rust_macro_invocation_services: self.rust_macro_invocation_services.clone(),
            rust_deref_models: self.rust_deref_models.clone(),
            language_call_context: self.language_call_context.clone(),
            analysis_generation: self.analysis_generation,
            workspace_id: &self.workspace_id,
            snapshots: &self.snapshots,
            languages: &self.languages,
            overlay_masks: &self.overlay_masks,
            content_mounts: self.content_mounts.clone(),
            explicit_model_authority: self.explicit_model_authority.clone(),
            classification_models: self.classification_models.clone(),
            hierarchy_crosswalks: self.hierarchy_crosswalks.clone(),
            point_reads: self.point_reads.clone(),
            macro_frontier_reads: self.macro_frontier_reads.clone(),
        }
    }
}

impl<'project, 'selection> SelectedResolutionOperationInput<'project, 'selection> {
    #[doc(hidden)]
    pub fn new(
        project: &'project dyn Project,
        workspace_id: &'selection WorkspaceId,
        snapshots: &'selection WorkspaceSnapshots,
        languages: &'selection [SelectedResolutionLanguage],
        overlay_masks: &'selection [SelectedResolutionOverlayMask],
    ) -> Self {
        Self {
            go_summaries_ready: false,
            python_summaries_ready: false,
            binary_operation_type_provider: None,
            project,
            analyzer: None,
            read_reuse: None,
            rust_macro_invocation_services: None,
            rust_deref_models: None,
            language_call_context: None,
            analysis_generation: project.analysis_generation(),
            workspace_id,
            snapshots,
            languages,
            overlay_masks,
            content_mounts: Vec::new(),
            explicit_model_authority: None,
            classification_models: None,
            hierarchy_crosswalks: None,
            point_reads: None,
            macro_frontier_reads: None,
        }
    }

    /// The caller has established readiness for its selected Go context set.
    #[doc(hidden)]
    pub fn with_go_summaries_ready(mut self) -> Self {
        self.go_summaries_ready = true;
        self
    }

    /// The caller established readiness for the selected Python environment.
    #[doc(hidden)]
    pub fn with_python_summaries_ready(mut self) -> Self {
        self.python_summaries_ready = true;
        self
    }

    /// Capture a query-local language producer for deferred call context.
    pub fn with_language_call_context(
        mut self,
        producer: Arc<dyn SelectedLanguageCallContextProducer + 'project>,
        recorder: Arc<dyn SelectedAnalyzerServices + 'project>,
        certifier: Arc<dyn SelectedAnalyzerServices + 'project>,
    ) -> Self {
        assert!(
            self.language_call_context
                .replace(SelectedLanguageCallContextCapability::new(
                    producer, recorder, certifier
                ))
                .is_none()
        );
        self
    }

    #[doc(hidden)]
    pub fn with_rust_deref_models(
        mut self,
        capability: RustDerefModelCapability<'project>,
    ) -> Self {
        assert!(self.rust_deref_models.replace(capability).is_none());
        self
    }

    /// Share pure persisted point reads with the other operations of this
    /// outer request. Without a share, each operation reads its own.
    #[doc(hidden)]
    pub fn with_point_reads(mut self, share: Arc<dyn PointReadShare + 'project>) -> Self {
        self.point_reads = Some(share);
        self
    }

    /// Share hierarchy crosswalks with the other operations of this outer
    /// request. Without a share, each operation builds its own.
    #[doc(hidden)]
    pub fn with_hierarchy_crosswalks(
        mut self,
        share: Arc<dyn super::crosswalk::HierarchyCrosswalkShare + 'project>,
    ) -> Self {
        self.hierarchy_crosswalks = Some(share);
        self
    }

    /// Supply read attribution without declaration or model authority. Rust
    /// invocation and operator readers share this operation-owned adapter.
    #[doc(hidden)]
    pub fn with_rust_read_attribution(
        mut self,
        services: Arc<dyn SelectedAnalyzerServices + 'project>,
    ) -> Self {
        assert!(self.rust_macro_invocation_services.is_none());
        self.rust_macro_invocation_services = Some(services);
        self
    }

    pub fn with_binary_operation_type_provider(
        mut self,
        provider: Arc<
            dyn crate::resolution::selected_type_reads::BinaryOperationTypeProvider + 'project,
        >,
    ) -> Self {
        self.binary_operation_type_provider = Some(provider);
        self
    }

    #[doc(hidden)]
    pub fn with_content_mounts(
        mut self,
        content_mounts: Vec<SelectedResolutionContentMountRequest>,
    ) -> Self {
        self.content_mounts = content_mounts;
        self
    }

    #[doc(hidden)]
    pub fn with_analyzer(mut self, analyzer: &'project dyn SelectedAnalyzerServices) -> Self {
        self.analyzer = Some(analyzer);
        self.read_reuse = Some(analyzer);
        self
    }

    /// Supply only negative reuse attribution, without declaration/model authority.
    #[doc(hidden)]
    pub fn with_read_reuse(mut self, read_reuse: &'project dyn ReadReuseRefusal) -> Self {
        self.read_reuse = Some(read_reuse);
        self
    }

    /// The pack models of the analyzer that owns this query, for root
    /// classification only. A language analyzer nested in a workspace cannot
    /// see them through its own services. Captures `Active` or `Absent`
    /// explicitly so a request's pinned absence is preserved and records the
    /// outer analyzer's host-bound no-model digest.
    #[doc(hidden)]
    pub fn with_classification_models(mut self, models: SelectedClassificationModels) -> Self {
        self.classification_models = Some(models);
        self
    }

    #[doc(hidden)]
    pub fn with_model_authority(
        mut self,
        authority: Option<Arc<dyn SelectedModelAuthority + Send + Sync>>,
    ) -> Self {
        assert!(
            self.explicit_model_authority.is_none(),
            "model authority is set once"
        );
        self.explicit_model_authority = Some(authority);
        self
    }
}

#[doc(hidden)]
pub struct SelectedResolutionOperationInputParts<'project, 'selection> {
    pub go_summaries_ready: bool,
    pub python_summaries_ready: bool,
    pub binary_operation_type_provider: Option<
        Arc<dyn crate::resolution::selected_type_reads::BinaryOperationTypeProvider + 'project>,
    >,
    pub project: &'project dyn Project,
    pub analyzer: Option<&'project dyn SelectedAnalyzerServices>,
    pub read_reuse: Option<&'project dyn ReadReuseRefusal>,
    pub rust_macro_invocation_services: Option<Arc<dyn SelectedAnalyzerServices + 'project>>,
    pub rust_deref_models: Option<RustDerefModelCapability<'project>>,
    pub language_call_context: Option<SelectedLanguageCallContextCapability<'project>>,
    pub analysis_generation: u64,
    pub workspace_id: &'selection WorkspaceId,
    pub snapshots: &'selection WorkspaceSnapshots,
    pub languages: &'selection [SelectedResolutionLanguage],
    pub overlay_masks: &'selection [SelectedResolutionOverlayMask],
    pub content_mounts: Vec<SelectedResolutionContentMountRequest>,
    pub explicit_model_authority: Option<Option<Arc<dyn SelectedModelAuthority + Send + Sync>>>,
    pub classification_models: Option<SelectedClassificationModels>,
    pub hierarchy_crosswalks: Option<Arc<dyn super::crosswalk::HierarchyCrosswalkShare + 'project>>,
    pub point_reads: Option<Arc<dyn PointReadShare + 'project>>,
    pub macro_frontier_reads: Option<Arc<dyn super::rust::SelectedMacroFrontierReads + 'project>>,
}

impl<'project, 'selection> SelectedResolutionOperationInput<'project, 'selection> {
    #[doc(hidden)]
    pub fn into_parts(self) -> SelectedResolutionOperationInputParts<'project, 'selection> {
        SelectedResolutionOperationInputParts {
            go_summaries_ready: self.go_summaries_ready,
            python_summaries_ready: self.python_summaries_ready,
            binary_operation_type_provider: self.binary_operation_type_provider,
            project: self.project,
            analyzer: self.analyzer,
            read_reuse: self.read_reuse,
            rust_macro_invocation_services: self.rust_macro_invocation_services,
            rust_deref_models: self.rust_deref_models,
            language_call_context: self.language_call_context,
            analysis_generation: self.analysis_generation,
            workspace_id: self.workspace_id,
            snapshots: self.snapshots,
            languages: self.languages,
            overlay_masks: self.overlay_masks,
            content_mounts: self.content_mounts,
            explicit_model_authority: self.explicit_model_authority,
            classification_models: self.classification_models,
            hierarchy_crosswalks: self.hierarchy_crosswalks,
            point_reads: self.point_reads,
            macro_frontier_reads: self.macro_frontier_reads,
        }
    }
}
impl<'project> CapturedSelectedResolutionInput<'project> {
    #[doc(hidden)]
    pub fn go_summaries_ready(&self) -> bool {
        self.go_summaries_ready
    }
    #[doc(hidden)]
    pub fn python_summaries_ready(&self) -> bool {
        self.python_summaries_ready
    }
    #[doc(hidden)]
    pub fn snapshots(&self) -> &WorkspaceSnapshots {
        &self.snapshots
    }
    #[doc(hidden)]
    pub fn hierarchy_crosswalks(
        &self,
    ) -> Option<&(dyn super::crosswalk::HierarchyCrosswalkShare + 'project)> {
        self.hierarchy_crosswalks.as_deref()
    }
    /// Workers of one request share the owner's receipt-verified frontier reads.
    #[doc(hidden)]
    pub fn macro_frontier_reads(
        &self,
    ) -> Option<Arc<dyn super::rust::SelectedMacroFrontierReads + 'project>> {
        self.macro_frontier_reads.clone()
    }
    #[doc(hidden)]
    pub fn set_macro_frontier_reads(
        &mut self,
        reads: Arc<dyn super::rust::SelectedMacroFrontierReads + 'project>,
    ) {
        self.macro_frontier_reads = Some(reads);
    }
    #[doc(hidden)]
    pub fn set_rust_macro_invocation_services(
        &mut self,
        services: Arc<dyn SelectedAnalyzerServices + 'project>,
    ) {
        self.rust_macro_invocation_services = Some(services);
    }
}
#[doc(hidden)]
pub enum SelectedOperationOpenOutcome<'input> {
    Ready(Box<dyn FullSelectedOperation<'input> + 'input>),
    Unavailable(SelectedResolutionUnavailable),
    Stale(SelectedResolutionStale),
    Cancelled,
}

impl std::fmt::Debug for SelectedOperationOpenOutcome<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(_) => formatter.write_str("Ready(..)"),
            Self::Unavailable(reason) => {
                formatter.debug_tuple("Unavailable").field(reason).finish()
            }
            Self::Stale(reason) => formatter.debug_tuple("Stale").field(reason).finish(),
            Self::Cancelled => formatter.write_str("Cancelled"),
        }
    }
}

#[doc(hidden)]
pub enum SelectedOperationOpenResult<'input, T> {
    Ready(Box<dyn FullSelectedOperation<'input> + 'input>),
    Legacy {
        value: T,
        reason: SelectedResolutionFallbackReason,
    },
    Cancelled,
}

impl<'input> SelectedOperationOpenOutcome<'input> {
    #[doc(hidden)]
    pub fn with_legacy<T>(
        self,
        cancellation: &CancellationToken,
        legacy: impl FnOnce() -> Result<T>,
    ) -> Result<SelectedOperationOpenResult<'input, T>> {
        Ok(match self {
            Self::Ready(operation) => SelectedOperationOpenResult::Ready(operation),
            Self::Unavailable(reason) => {
                let Some((value, reason)) = run_selected_resolution_legacy(
                    cancellation,
                    SelectedResolutionFallbackReason::Unavailable(reason),
                    legacy,
                )?
                else {
                    return Ok(SelectedOperationOpenResult::Cancelled);
                };
                SelectedOperationOpenResult::Legacy { value, reason }
            }
            Self::Stale(reason) => {
                let Some((value, reason)) = run_selected_resolution_legacy(
                    cancellation,
                    SelectedResolutionFallbackReason::Stale(reason),
                    legacy,
                )?
                else {
                    return Ok(SelectedOperationOpenResult::Cancelled);
                };
                SelectedOperationOpenResult::Legacy { value, reason }
            }
            Self::Cancelled => SelectedOperationOpenResult::Cancelled,
        })
    }
}

/// Store-owned construction of a request-local selected operation.
pub trait SelectedResolutionOperationOpenApi: Send + Sync {
    fn admit_cached_selected_content(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        key: &BlobKey,
        expected_input: &ResolutionContentInput,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome>;
    fn admit_cached_selected_content_for_epoch(
        &self,
        owner: &WorkspaceSnapshotId,
        persisted_relative_path: &str,
        key: &BlobKey,
        expected_input: &ResolutionContentInput,
        expected_epoch: &str,
        cancellation: &CancellationToken,
    ) -> Result<ResolutionContentPublicationOutcome>;
    fn open_selected_mount_inventory_with_content_mounts(
        &self,
        workspace_id: &WorkspaceId,
        snapshots: &WorkspaceSnapshots,
        languages: &[SelectedResolutionLanguage],
        overlay_masks: &[SelectedResolutionOverlayMask],
        content_mounts: &[SelectedResolutionContentMountRequest],
        cancellation: &CancellationToken,
    ) -> Result<SelectedMountInventoryOpenOutcome<'_>>;

    fn open_selected_operation<'store, 'project, 'selection>(
        &'store self,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedOperationOpenOutcome<'project>>
    where
        'store: 'project;

    fn open_deferred_rust_selected_operation<'store, 'project, 'selection>(
        &'store self,
        frame: &dyn crate::backend::RetainedRustOperationFrame,
        input: SelectedResolutionOperationInput<'project, 'selection>,
        cancellation: &CancellationToken,
    ) -> Result<SelectedOperationOpenOutcome<'project>>
    where
        'store: 'project;
}

impl<'p, 's> SelectedResolutionOperationInput<'p, 's> {
    #[doc(hidden)]
    pub fn languages(&self) -> &[SelectedResolutionLanguage] {
        self.languages
    }
}
impl CapturedSelectedResolutionInput<'_> {
    #[doc(hidden)]
    pub fn languages(&self) -> &[SelectedResolutionLanguage] {
        &self.languages
    }
    #[doc(hidden)]
    pub fn analysis_generation(&self) -> u64 {
        self.analysis_generation
    }
    #[doc(hidden)]
    pub fn project(&self) -> &dyn Project {
        self.project
    }
}
