//! The binding retains selection intent, never an opened catalog or a status copy.

use super::*;
use crate::analyzer::semantic_model::SemanticModelActivationRead;
use crate::analyzer::semantic_model::runtime::SelectedDependencyActivationInputs;
use crate::analyzer::workspace::{
    DependencyPackPublicationKind, InstalledDependencyPackActivationOutcome,
    SemanticModelActivationTransaction, StagedDependencyDiscoveryHandoff,
};
use brokk_bifrost_core::retention_budget::AllocationCharge;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedWorkspaceSources {
    catalog_root: PathBuf,
    workspace_model_root: Option<PathBuf>,
    config: Option<WorkspacePacksConfig>,
    intrinsic_shipped_models: bool,
}
impl OwnedWorkspaceSources {
    fn capture(sources: WorkspaceActivationSources<'_>) -> Self {
        Self {
            catalog_root: sources.catalog_root.to_owned(),
            workspace_model_root: sources.workspace_model_root.map(Path::to_owned),
            config: sources.config.cloned(),
            intrinsic_shipped_models: sources.intrinsic_shipped_models,
        }
    }
    // Question slots bind requested inputs even when discovery is disabled.
    // The already captured document remains the sole discovery authority.
    fn capture_selected(
        sources: WorkspaceActivationSources<'_>,
        selected: &[DependencyPackEcosystem],
        previous: Option<&SelectedCatalogSource>,
    ) -> Self {
        let mut owned = Self::capture(sources);
        if let Some(previous) = previous {
            let fresh = sources
                .config
                .map(WorkspacePacksConfig::ecosystems)
                .unwrap_or(&DependencyPackEcosystem::ALL);
            let prior = previous.discovery_ecosystems();
            let mut merged = DependencyPackEcosystem::ALL
                .into_iter()
                .filter(|ecosystem| {
                    if selected.contains(ecosystem) {
                        fresh.contains(ecosystem)
                    } else {
                        prior.contains(ecosystem)
                    }
                })
                .collect::<Vec<_>>();
            merged.sort();
            merged.dedup();
            let config = owned.config.get_or_insert_with(|| WorkspacePacksConfig {
                schema_version: 1,
                catalog: None,
                ecosystems: vec![],
                enable: vec![],
                python_runtime_environments: vec![],
            });
            config.ecosystems = merged;
        }
        owned
    }

    fn borrowed(&self) -> WorkspaceActivationSources<'_> {
        WorkspaceActivationSources {
            catalog_root: &self.catalog_root,
            workspace_model_root: self.workspace_model_root.as_deref(),
            config: self.config.as_ref(),
            intrinsic_shipped_models: self.intrinsic_shipped_models,
        }
    }
}

#[derive(Debug)]
struct LegacySelection {
    catalog_root: PathBuf,
    workspace_model_root: Option<PathBuf>,
    request: SemanticModelActivationRequest,
}
impl LegacySelection {
    fn activate(
        &self,
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
    ) -> Result<WorkspacePacksActivation, WorkspaceActivationError> {
        activate_legacy_workspace_semantic_sources_in_catalog(
            transaction,
            catalog,
            WorkspaceActivationSources {
                catalog_root: &self.catalog_root,
                workspace_model_root: self.workspace_model_root.as_deref(),
                config: None,
                intrinsic_shipped_models: true,
            },
            &self.request,
        )
    }
}

fn retain_persistence(
    persistence: Option<crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>>,
) -> Option<(Arc<crate::analyzer::store::AnalyzerStore>, String)> {
    persistence.map(|persistence| {
        (
            Arc::clone(persistence.store),
            persistence.scope_id.to_owned(),
        )
    })
}

fn persistence_identity(
    persistence: Option<crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>>,
) -> Option<(String, usize)> {
    persistence.map(|persistence| {
        (
            persistence.scope_id.to_owned(),
            Arc::as_ptr(persistence.store).cast::<()>() as usize,
        )
    })
}

fn replay_persistence(
    persistence: &Option<(Arc<crate::analyzer::store::AnalyzerStore>, String)>,
) -> Option<crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>> {
    persistence.as_ref().map(|(store, scope)| {
        crate::analyzer::semantic_model::SemanticModelActivationPersistence {
            store,
            scope_id: scope,
        }
    })
}

#[derive(Debug)]
struct RuntimeSelection {
    inputs: ActivationInputs,
    dependency_evidence:
        Option<Vec<crate::analyzer::semantic_model::DependencyEvidencePublication>>,
}

#[derive(Debug)]
struct DependencySelection {
    slices: Vec<SelectedDependencyActivationInputs>,
    config: Box<AnalyzerConfig>,
    ecosystems: Vec<DependencyPackEcosystem>,
    limits: DependencyPackLimits,
    inputs: ActivationInputs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WorkspaceRecompute {
    Pinned,
    SessionDefault,
}

#[derive(Debug, Clone)]
struct WorkspaceSelection {
    slices: Vec<SelectedDependencyActivationInputs>,
    config: Box<AnalyzerConfig>,
    sources: OwnedWorkspaceSources,
    additional_evidence: Vec<SemanticModelActivationEvidence>,
    base_request: SemanticModelActivationRequest,
    recompute: WorkspaceRecompute,
}

// Each consuming continuation holds the same immutable recipe allocation as
// the source descriptor. A legacy selection has no dependency scope at all.
#[derive(Debug, Clone)]
enum SelectionRecipe {
    Legacy(Arc<LegacySelection>),
    Runtime(Arc<RuntimeSelection>),
    Dependencies(Arc<DependencySelection>),
    Workspace(Arc<WorkspaceSelection>),
}

/// One resident comparison for the complete acquisition intent. Derived
/// pipeline evidence is projected by its captured recipe, never by a raw caller.
#[derive(PartialEq, Eq)]
struct AcquisitionIntentIdentity<'a> {
    catalog: crate::analyzer::semantic_model::catalog::CatalogSelectionIdentity,
    persistence: Option<(String, usize)>,
    recipe: RecipeIntentIdentity<'a>,
}
#[derive(PartialEq, Eq)]
struct IntentInputs<'a> {
    request: String,
    preparation_failures: &'a [crate::analyzer::semantic_model::RecordedPreparationFailure],
    graph: Option<&'a crate::analyzer::semantic_model::RustSelectedCargoGraph>,
}
impl<'a> IntentInputs<'a> {
    fn capture(inputs: &'a ActivationInputs) -> Result<Self, CatalogError> {
        Ok(Self {
            request: intent_request(&inputs.request)?,
            preparation_failures: inputs.preparation_failures.as_slice(),
            graph: inputs.rust_cargo_graph.as_ref(),
        })
    }
}
#[derive(PartialEq, Eq)]
struct IntentSlice<'a> {
    ecosystem: DependencyPackEcosystem,
    config: &'a AnalyzerConfig,
    limits: DependencyPackLimits,
    inputs: IntentInputs<'a>,
}
#[derive(PartialEq, Eq)]
enum RecipeIntentIdentity<'a> {
    Runtime {
        inputs: IntentInputs<'a>,
        evidence: Option<&'a [crate::analyzer::semantic_model::DependencyEvidencePublication]>,
    },
    Dependencies {
        slices: Vec<IntentSlice<'a>>,
        config: &'a AnalyzerConfig,
        ecosystems: &'a [DependencyPackEcosystem],
        limits: DependencyPackLimits,
        inputs: IntentInputs<'a>,
    },
    Workspace {
        slices: Vec<IntentSlice<'a>>,
        config: &'a AnalyzerConfig,
        sources: &'a OwnedWorkspaceSources,
        additional: &'a [SemanticModelActivationEvidence],
        request: String,
        recompute: &'a WorkspaceRecompute,
    },
    Legacy {
        catalog_root: &'a Path,
        workspace_model_root: Option<&'a Path>,
        request: String,
    },
}
impl RecipeIntentIdentity<'_> {
    fn kind(&self) -> &'static str {
        match self {
            Self::Runtime { .. } => "raw Runtime",
            Self::Dependencies { .. } => "Dependencies",
            Self::Workspace { .. } => "Workspace",
            Self::Legacy { .. } => "Legacy",
        }
    }
}
fn intent_request(request: &SemanticModelActivationRequest) -> Result<String, CatalogError> {
    crate::analyzer::semantic_model::runtime_request_key(request).map_err(CatalogError::Integrity)
}
fn intent_slices(
    slices: &[SelectedDependencyActivationInputs],
) -> Result<Vec<IntentSlice<'_>>, CatalogError> {
    slices
        .iter()
        .map(|slice| {
            Ok(IntentSlice {
                ecosystem: slice.ecosystem,
                config: &slice.config,
                limits: slice.limits,
                inputs: IntentInputs::capture(&slice.inputs)?,
            })
        })
        .collect()
}
impl SelectionRecipe {
    fn intent_identity(&self) -> Result<RecipeIntentIdentity<'_>, CatalogError> {
        Ok(match self {
            Self::Runtime(selection) => RecipeIntentIdentity::Runtime {
                inputs: IntentInputs::capture(&selection.inputs)?,
                evidence: selection.dependency_evidence.as_deref(),
            },
            Self::Dependencies(selection) => RecipeIntentIdentity::Dependencies {
                slices: intent_slices(&selection.slices)?,
                config: &selection.config,
                ecosystems: &selection.ecosystems,
                limits: selection.limits,
                inputs: IntentInputs::capture(&selection.inputs)?,
            },
            Self::Workspace(selection) => RecipeIntentIdentity::Workspace {
                slices: intent_slices(&selection.slices)?,
                config: &selection.config,
                sources: &selection.sources,
                additional: &selection.additional_evidence,
                request: intent_request(&selection.base_request)?,
                recompute: &selection.recompute,
            },
            Self::Legacy(selection) => RecipeIntentIdentity::Legacy {
                catalog_root: &selection.catalog_root,
                workspace_model_root: selection.workspace_model_root.as_deref(),
                request: intent_request(&selection.request)?,
            },
        })
    }
}

/// One immutable selection descriptor, owned by the analysis publication.
///
/// The original open brackets SQLite acquisition with the stat-only witness.
/// Replacement and restoration within those brackets, or later inode reuse,
/// can alias that witness. Path/schema/version checks and digest-verified pack
/// contents still apply; size, mtime and WAL checkpoints are not identities.
pub(crate) struct SelectedCatalogSource {
    root: PathBuf,
    object_identity: Option<(u64, u64)>,
    options: (CatalogOpenMode, CatalogOptions),
    generated_root: Option<PathBuf>,
    session_inputs: Vec<Arc<crate::analyzer::semantic_model::catalog::RetainedSessionRegistration>>,
    persistence: Option<(Arc<crate::analyzer::store::AnalyzerStore>, String)>,
    recipe: SelectionRecipe,
    _charge: AllocationCharge,
}
impl fmt::Debug for SelectedCatalogSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectedCatalogSource")
            .field("root", &self.root)
            .field("object_identity", &self.object_identity)
            .field("recipe", &self.recipe)
            .finish()
    }
}

/// Completed convenience refresh. The catalog leaves the owner by value.
pub struct SelectedCatalogRefresh {
    pub catalog: Arc<SemanticPackCatalog>,
    pub activation: Option<WorkspacePacksActivation>,
    pub config: Option<WorkspacePacksConfig>,
    pub ecosystems: Vec<DependencyPackEcosystem>,
    pub bootstrap: Option<Arc<WorkspaceBootstrapSelection>>,
    pub activation_read: SemanticModelActivationRead,
}

/// Transient result metadata for the existing session capability and warm.
/// The activation Read is transported from its producer, never recaptured.
pub struct SelectedCatalogRefreshMetadata {
    pub config: Option<WorkspacePacksConfig>,
    pub ecosystems: Vec<DependencyPackEcosystem>,
    pub jdk_alias_outcomes: Option<
        std::collections::BTreeMap<
            String,
            brokk_bifrost_core::analyzer::external_selection::JdkAliasRefreshOutcome,
        >,
    >,
    pub registration_evidence: Vec<SemanticModelActivationEvidence>,
    pub release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    pub release_bundle_witness: Option<ReleaseBundleWitness>,
    pub pending_acquisitions: Vec<PendingDependencyPackAcquisition>,
    pub shipped_pack_acquisition_pending: Option<String>,
    pub bootstrap: Option<Arc<WorkspaceBootstrapSelection>>,
    pub activation_read: SemanticModelActivationRead,
}

fn extract_jdk_alias_outcomes(
    ecosystems: &[crate::analyzer::DependencyPackEcosystemOutcome],
) -> Option<
    std::collections::BTreeMap<
        String,
        brokk_bifrost_core::analyzer::external_selection::JdkAliasRefreshOutcome,
    >,
> {
    ecosystems
        .iter()
        .find(|outcome| outcome.ecosystem == DependencyPackEcosystem::Jvm)
        .and_then(|outcome| outcome.preparation.as_ref())
        .map(|preparation| preparation.jdk_alias_outcomes.clone())
}

/// The active preparation owns its verified catalog through installation.
/// A host may pin it with the existing capability before an install can fail.
/// The operation plan retains no catalog, SQLite connection or temporary root.
pub struct PreparedSelectedCatalogRefresh<'activation, 'owner> {
    catalog: Arc<SemanticPackCatalog>,
    plan: SelectedCatalogRefreshPlan<'activation, 'owner>,
}
impl<'activation, 'owner> PreparedSelectedCatalogRefresh<'activation, 'owner> {
    pub fn catalog(&self) -> &Arc<SemanticPackCatalog> {
        &self.catalog
    }

    pub fn config(&self) -> Option<WorkspacePacksConfig> {
        self.plan.source.config()
    }

    /// Consume the verified catalog together with its operation plan. A host
    /// cannot substitute a different catalog between preparation and install.
    ///
    /// ```compile_fail
    /// use brokk_bifrost_analysis::analyzer::packs_document::PreparedSelectedCatalogRefresh;
    /// use brokk_bifrost_analysis::analyzer::semantic_model::SemanticPackCatalog;
    /// fn cannot_substitute(prepared: PreparedSelectedCatalogRefresh<'_, '_>, other: &SemanticPackCatalog) {
    ///     prepared.install(other);
    /// }
    /// ```
    pub fn install(
        self,
    ) -> Result<InstalledSelectedCatalogRefresh<'activation, 'owner>, WorkspaceActivationError>
    {
        self.plan.install(self.catalog)
    }

    /// Run the configured stage directly without publishing an interim
    /// installed-stage snapshot, preserving a carried stale activation for
    /// Tier 1/Tier 2 reuse (#14705) while keeping the warm Pending (#9840).
    pub fn complete_directly(
        self,
    ) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        self.plan.complete_directly(self.catalog)
    }
}

/// Installing consumes the plan; completing consumes the installed stage.
/// Both operations borrow the exact producer token chosen during preparation.
struct SelectedCatalogRefreshPlan<'activation, 'owner> {
    transaction: &'activation SemanticModelActivationTransaction<'owner>,
    source: Arc<SelectedCatalogSource>,
    selected: Option<Vec<DependencyPackEcosystem>>,
}

// Only an installed stage can own a completion. The typed recipe determines
// its operation without a runtime predicate or a second source selection.
enum RefreshCompletion {
    Settled(Option<Box<WorkspacePacksActivation>>),
    Legacy(Arc<LegacySelection>),
    Workspace {
        scope: Vec<DependencyPackEcosystem>,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
    },
    Dependencies {
        selection: Arc<DependencySelection>,
        scope: Vec<DependencyPackEcosystem>,
        handoff: Option<StagedDependencyDiscoveryHandoff>,
    },
}

pub struct InstalledSelectedCatalogRefresh<'activation, 'owner> {
    plan: SelectedCatalogRefreshPlan<'activation, 'owner>,
    catalog: Arc<SemanticPackCatalog>,
    completion: RefreshCompletion,
    jdk_alias_outcomes: Option<
        std::collections::BTreeMap<
            String,
            brokk_bifrost_core::analyzer::external_selection::JdkAliasRefreshOutcome,
        >,
    >,
    registration_evidence: Vec<SemanticModelActivationEvidence>,
    release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    release_bundle_witness: Option<ReleaseBundleWitness>,
    pending_acquisitions: Vec<PendingDependencyPackAcquisition>,
    shipped_pack_acquisition_pending: Option<String>,
}

pub struct CompletedSelectedCatalogRefresh {
    pub catalog: Arc<SemanticPackCatalog>,
    pub activation: Option<WorkspacePacksActivation>,
    pub metadata: SelectedCatalogRefreshMetadata,
}

impl SelectedCatalogSource {
    pub(crate) fn matches_catalog(&self, catalog: &SemanticPackCatalog) -> bool {
        self.root == catalog.root() && self.object_identity == catalog.selected_object_identity()
    }

    /// An exactly verified runtime recovery reuses the recipe and changes only
    /// the analyzer Store that owns its persisted active-set membership.
    pub(crate) fn with_rebuilt_runtime_store(
        self: &Arc<Self>,
        store: &Arc<crate::analyzer::store::AnalyzerStore>,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Arc<Self> {
        let Some((previous, scope)) = self.persistence.as_ref() else {
            return Arc::clone(self);
        };
        if Arc::ptr_eq(previous, store) {
            return Arc::clone(self);
        }
        Arc::new(Self {
            root: self.root.clone(),
            object_identity: self.object_identity,
            options: self.options.clone(),
            generated_root: self.generated_root.clone(),
            session_inputs: self.session_inputs.clone(),
            persistence: Some((Arc::clone(store), scope.clone())),
            recipe: self.recipe.clone(),
            _charge: AllocationCharge::acquire_required_with_control(
                budget,
                self._charge.bytes().try_into().unwrap_or(usize::MAX),
            ),
        })
    }

    fn capture(
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
        catalog: &SemanticPackCatalog,
        recipe: SelectionRecipe,
        persistence: Option<(Arc<crate::analyzer::store::AnalyzerStore>, String)>,
    ) -> Arc<Self> {
        let recomputed_workspace_root = match &recipe {
            SelectionRecipe::Workspace(selection) => {
                selection.sources.workspace_model_root.as_deref()
            }
            SelectionRecipe::Legacy(selection) => selection.workspace_model_root.as_deref(),
            SelectionRecipe::Runtime(_) | SelectionRecipe::Dependencies(_) => None,
        };
        let recomputed_shipped_bootstrap = match &recipe {
            SelectionRecipe::Workspace(selection) => selection.sources.intrinsic_shipped_models,
            SelectionRecipe::Legacy(_) => true,
            SelectionRecipe::Runtime(_) | SelectionRecipe::Dependencies(_) => false,
        };
        let session_inputs = catalog.retain_session_inputs(
            budget,
            recomputed_workspace_root,
            recomputed_shipped_bootstrap,
        );
        let bytes = std::mem::size_of::<Self>()
            + session_inputs.capacity()
                * std::mem::size_of::<
                    Arc<crate::analyzer::semantic_model::catalog::RetainedSessionRegistration>,
                >()
            + catalog.root().as_os_str().as_encoded_bytes().len()
            + catalog
                .selected_generated_root()
                .map_or(0, |path| path.as_os_str().as_encoded_bytes().len())
            + format!("{recipe:?}").len().saturating_mul(8)
            + persistence
                .as_ref()
                .map_or(0, |(_, scope)| scope.capacity());
        Arc::new(Self {
            root: catalog.root().to_owned(),
            object_identity: catalog.selected_object_identity(),
            options: catalog.selected_open_options(),
            generated_root: catalog.selected_generated_root().map(Path::to_owned),
            session_inputs,
            recipe,
            persistence,
            _charge: AllocationCharge::acquire_required_with_control(budget, bytes),
        })
    }

    pub(crate) fn runtime(
        catalog: &SemanticPackCatalog,
        request: &SemanticModelActivationRequest,
        dependency_evidence: Option<
            &[crate::analyzer::semantic_model::DependencyEvidencePublication],
        >,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        budget: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Arc<Self> {
        Self::capture(
            budget,
            catalog,
            SelectionRecipe::Runtime(Arc::new(RuntimeSelection {
                inputs: request.clone().into(),
                dependency_evidence: dependency_evidence.map(<[_]>::to_vec),
            })),
            retain_persistence(persistence),
        )
    }

    fn catalog_identity(
        &self,
    ) -> crate::analyzer::semantic_model::catalog::CatalogSelectionIdentity {
        let mut session_inputs = self
            .session_inputs
            .iter()
            .map(|input| input.input_identity())
            .collect::<Vec<_>>();
        session_inputs.sort_unstable();
        session_inputs.dedup();
        crate::analyzer::semantic_model::catalog::CatalogSelectionIdentity {
            root: self.root.clone(),
            object: self.object_identity,
            generated_root: self.generated_root.clone(),
            mode: self.options.0,
            decode_limits: self.options.1.decode_limits,
            session_inputs,
        }
    }
    fn intent_identity(&self) -> Result<AcquisitionIntentIdentity<'_>, CatalogError> {
        self.validation()?;
        Ok(AcquisitionIntentIdentity {
            catalog: self.catalog_identity(),
            persistence: persistence_identity(self.persistence()),
            recipe: self.recipe.intent_identity()?,
        })
    }
    fn compare_intent(&self, proposed: AcquisitionIntentIdentity<'_>) -> Result<(), CatalogError> {
        let committed = self.intent_identity()?;
        if committed == proposed {
            return Ok(());
        }
        Err(CatalogError::ActivationBindingConflict {
            field: "acquisition intent",
            committed: format!(
                "{}; incoming {}",
                committed.recipe.kind(),
                proposed.recipe.kind()
            ),
        })
    }
    pub(crate) fn verify_reselection(&self, proposed: &Self) -> Result<(), CatalogError> {
        self.compare_intent(proposed.intent_identity()?)
    }

    pub(crate) fn verify_selected_catalog(
        &self,
        catalog: &SemanticPackCatalog,
    ) -> Result<(), CatalogError> {
        if self.catalog_identity()
            == catalog.selection_identity(
                self.recomputed_workspace_root(),
                self.recomputed_shipped_bootstrap(),
            )
        {
            return Ok(());
        }
        Err(CatalogError::ActivationBindingConflict {
            field: "catalog/session inputs",
            committed: self.root.display().to_string(),
        })
    }
    /// Bind the recipe's immutable retained set to the same read that supplies
    /// the resolution fence. Workspace and shipped-bootstrap inputs are omitted
    /// only for recipes which explicitly recompute them on replay.
    pub(crate) fn with_verified_catalog_read<T>(
        &self,
        catalog: &SemanticPackCatalog,
        fence: crate::analyzer::semantic_model::catalog::CatalogReadFence,
        apply: impl FnOnce(crate::analyzer::semantic_model::SemanticPackCatalogCacheIdentity) -> T,
    ) -> Result<T, CatalogError> {
        let expected_selection = self.catalog_identity();
        catalog.with_selection_read(
            self.recomputed_workspace_root(),
            self.recomputed_shipped_bootstrap(),
            fence,
            |selection, identity| {
                if expected_selection != selection {
                    return Err(Self::catalog_read_conflict());
                }
                Ok(apply(identity))
            },
        )?
    }

    pub(crate) fn catalog_read_conflict() -> CatalogError {
        CatalogError::ActivationBindingConflict {
            field: "acquisition intent",
            committed: "catalog read changed during selection".into(),
        }
    }

    pub(crate) fn verify_direct_inputs(
        &self,
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
        runtime_evidence: Option<&[crate::analyzer::semantic_model::DependencyEvidencePublication]>,
    ) -> Result<(), CatalogError> {
        let previous = Self::previous_dependency_intent(transaction, dependencies);
        let (recipe, persistence) = Self::direct_intent(
            previous.as_deref(),
            inputs,
            persistence,
            dependencies,
            runtime_evidence,
        );
        self.compare_intent(AcquisitionIntentIdentity {
            catalog: catalog.selection_identity(None, false),
            persistence: persistence_identity(replay_persistence(&persistence)),
            recipe: recipe.intent_identity()?,
        })
    }
    /// Only a consuming dependency/workspace/legacy pipeline may project its
    /// recomputed evidence. Its captured configuration, source recipe and caller evidence
    /// remain fixed, while request globals and persistence must still match.
    pub(crate) fn verify_pipeline_inputs(
        &self,
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
    ) -> Result<(), CatalogError> {
        let mut proposed = self.intent_identity()?;
        let mut projected = inputs.request.clone();
        projected.evidence = self.global_request().evidence.clone();
        projected.approximate_standard_libraries =
            self.global_request().approximate_standard_libraries.clone();
        if matches!(&self.recipe, SelectionRecipe::Legacy(_))
            || matches!(
                &self.recipe,
                SelectionRecipe::Workspace(selection) if selection.sources.intrinsic_shipped_models
            )
        {
            projected.release_selection = self.global_request().release_selection.clone();
        }
        match &mut proposed.recipe {
            RecipeIntentIdentity::Workspace { request, .. }
            | RecipeIntentIdentity::Legacy { request, .. } => {
                *request = intent_request(&projected)?
            }
            RecipeIntentIdentity::Dependencies { inputs, .. } => {
                inputs.request = intent_request(&projected)?
            }
            RecipeIntentIdentity::Runtime { .. } => {
                return self.verify_direct_inputs(
                    transaction,
                    catalog,
                    inputs,
                    persistence,
                    dependencies,
                    None,
                );
            }
        }
        // The consuming dependency continuation owns its captured per-slice
        // config and limits; its aggregate argument cannot replace siblings.
        proposed.catalog = catalog.selection_identity(
            self.recomputed_workspace_root(),
            self.recomputed_shipped_bootstrap(),
        );
        proposed.persistence = persistence_identity(persistence.or(self.persistence()));
        self.compare_intent(proposed)
    }

    fn recomputed_workspace_root(&self) -> Option<&Path> {
        match &self.recipe {
            SelectionRecipe::Workspace(selection) => {
                selection.sources.workspace_model_root.as_deref()
            }
            SelectionRecipe::Legacy(selection) => selection.workspace_model_root.as_deref(),
            SelectionRecipe::Runtime(_) | SelectionRecipe::Dependencies(_) => None,
        }
    }

    fn recomputed_shipped_bootstrap(&self) -> bool {
        match &self.recipe {
            SelectionRecipe::Workspace(selection) => selection.sources.intrinsic_shipped_models,
            SelectionRecipe::Legacy(_) => true,
            SelectionRecipe::Runtime(_) | SelectionRecipe::Dependencies(_) => false,
        }
    }

    pub(crate) fn matches_capability(&self, capability: &WorkspaceActivationUpdateSource) -> bool {
        self.root == capability.catalog.root()
            && self.object_identity == capability.catalog.selected_object_identity()
    }

    pub(crate) fn validation(&self) -> Result<(), CatalogError> {
        self.object_identity.map(|_| ()).ok_or_else(|| {
            CatalogError::Integrity(format!(
                "selected catalog database at {} is missing or unverifiable",
                self.root.display(),
            ))
        })
    }

    pub(crate) fn direct(
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
        runtime_evidence: Option<&[crate::analyzer::semantic_model::DependencyEvidencePublication]>,
    ) -> Result<Arc<Self>, CatalogError> {
        let previous = Self::previous_dependency_intent(transaction, dependencies);
        if let Some(previous) = &previous {
            previous.check_subset_binding(catalog, &inputs.request, persistence)?;
        }
        let (recipe, owned_persistence) = Self::direct_intent(
            previous.as_deref(),
            inputs,
            persistence,
            dependencies,
            runtime_evidence,
        );
        Ok(Self::capture(
            transaction.workspace().retention_budget(),
            catalog,
            recipe,
            owned_persistence,
        ))
    }

    fn previous_dependency_intent(
        transaction: &SemanticModelActivationTransaction<'_>,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
    ) -> Option<Arc<Self>> {
        dependencies.filter(|(_, _, _, kind)| *kind == DependencyPackPublicationKind::Subset)?;
        transaction
            .workspace()
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().selected_catalog_source())
    }

    fn direct_intent(
        previous: Option<&Self>,
        inputs: ActivationInputs,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
        dependencies: Option<(
            &AnalyzerConfig,
            &[DependencyPackEcosystem],
            DependencyPackLimits,
            DependencyPackPublicationKind,
        )>,
        runtime_evidence: Option<&[crate::analyzer::semantic_model::DependencyEvidencePublication]>,
    ) -> (
        SelectionRecipe,
        Option<(Arc<crate::analyzer::store::AnalyzerStore>, String)>,
    ) {
        let mut owned_persistence = retain_persistence(persistence);
        let recipe = match dependencies {
            Some((config, selected, limits, _kind)) => {
                if let Some(previous) = previous
                    && owned_persistence.is_none()
                {
                    owned_persistence = previous.persistence.clone();
                }
                let slices = dependency_slices(
                    config,
                    selected,
                    limits,
                    &inputs,
                    previous.and_then(Self::dependency_slices),
                );
                let inputs = aggregate_dependency_inputs(
                    inputs,
                    &slices,
                    selected,
                    previous.and_then(Self::recipe_inputs),
                );
                let ecosystems = slices.iter().map(|slice| slice.ecosystem).collect();
                SelectionRecipe::Dependencies(Arc::new(DependencySelection {
                    slices,
                    config: Box::new(
                        previous
                            .and_then(Self::dependency_default_config)
                            .unwrap_or(config)
                            .clone(),
                    ),
                    ecosystems,
                    limits: previous
                        .and_then(Self::dependency_default_limits)
                        .unwrap_or(limits),
                    inputs,
                }))
            }
            None => SelectionRecipe::Runtime(Arc::new(RuntimeSelection {
                inputs,
                dependency_evidence: runtime_evidence.map(<[_]>::to_vec),
            })),
        };
        (recipe, owned_persistence)
    }

    pub(crate) fn dependency_slices(&self) -> Option<&[SelectedDependencyActivationInputs]> {
        match &self.recipe {
            SelectionRecipe::Dependencies(selection) => Some(&selection.slices),
            SelectionRecipe::Workspace(selection) => Some(&selection.slices),
            _ => None,
        }
    }

    pub(crate) fn dependency_config_for(
        &self,
        ecosystem: DependencyPackEcosystem,
    ) -> Option<&AnalyzerConfig> {
        self.dependency_slices()
            .and_then(|slices| slices.iter().find(|slice| slice.ecosystem == ecosystem))
            .map(|slice| slice.config.as_ref())
            .or_else(|| self.dependency_default_config())
    }

    pub(crate) fn dependency_default_config(&self) -> Option<&AnalyzerConfig> {
        match &self.recipe {
            SelectionRecipe::Dependencies(selection) => Some(&selection.config),
            SelectionRecipe::Workspace(selection) => Some(&selection.config),
            _ => None,
        }
    }

    pub(crate) fn dependency_default_limits(&self) -> Option<DependencyPackLimits> {
        match &self.recipe {
            SelectionRecipe::Dependencies(selection) => Some(selection.limits),
            SelectionRecipe::Workspace(_) => Some(DependencyPackLimits::default()),
            _ => None,
        }
    }

    pub(crate) fn discovery_ecosystems(&self) -> &[DependencyPackEcosystem] {
        match &self.recipe {
            SelectionRecipe::Workspace(selection) => selection
                .sources
                .config
                .as_ref()
                .map(WorkspacePacksConfig::ecosystems)
                .unwrap_or(&DependencyPackEcosystem::ALL),
            SelectionRecipe::Dependencies(selection) => &selection.ecosystems,
            SelectionRecipe::Runtime(_) | SelectionRecipe::Legacy(_) => &[],
        }
    }

    pub(crate) fn retains_dependency_ecosystem(&self, ecosystem: DependencyPackEcosystem) -> bool {
        let evidence = match &self.recipe {
            SelectionRecipe::Workspace(selection) => &selection.additional_evidence,
            SelectionRecipe::Dependencies(selection) => &selection.inputs.request.evidence,
            // Raw/legacy selections do not declare discovery-slice removal.
            SelectionRecipe::Runtime(_) | SelectionRecipe::Legacy(_) => return true,
        };
        self.discovery_ecosystems().contains(&ecosystem)
            || evidence.iter().any(|entry| {
                DependencyPackEcosystem::from_activation_evidence(&entry.language, &entry.ecosystem)
                    == Some(ecosystem)
            })
    }

    // The operation consumes exactly the captured recipe used by replay.
    pub(crate) fn with_workspace_operation<T>(
        &self,
        run: impl FnOnce(
            &AnalyzerConfig,
            WorkspaceActivationSources<'_>,
            &[SemanticModelActivationEvidence],
        ) -> Result<T, WorkspaceActivationError>,
    ) -> Result<T, WorkspaceActivationError> {
        let SelectionRecipe::Workspace(selection) = &self.recipe else {
            return Err(CatalogError::Integrity(
                "workspace operation requires its staged workspace recipe".into(),
            )
            .into());
        };
        let config = self.config();
        let mut sources = selection.sources.borrowed();
        sources.config = config.as_ref();
        run(&selection.config, sources, &selection.additional_evidence)
    }

    pub(crate) fn recipe_inputs(&self) -> Option<&ActivationInputs> {
        match &self.recipe {
            SelectionRecipe::Runtime(selection) => Some(&selection.inputs),
            SelectionRecipe::Dependencies(selection) => Some(&selection.inputs),
            _ => None,
        }
    }

    pub(crate) fn persistence(
        &self,
    ) -> Option<crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>> {
        replay_persistence(&self.persistence)
    }

    pub(crate) fn global_request(&self) -> &SemanticModelActivationRequest {
        match &self.recipe {
            SelectionRecipe::Runtime(selection) => &selection.inputs.request,
            SelectionRecipe::Dependencies(selection) => &selection.inputs.request,
            SelectionRecipe::Workspace(selection) => &selection.base_request,
            SelectionRecipe::Legacy(selection) => &selection.request,
        }
    }

    fn check_subset_binding(
        &self,
        catalog: &SemanticPackCatalog,
        request: &SemanticModelActivationRequest,
        persistence: Option<
            crate::analyzer::semantic_model::SemanticModelActivationPersistence<'_>,
        >,
    ) -> Result<(), CatalogError> {
        let committed = self.global_request();
        let conflict = |field, value| CatalogError::ActivationBindingConflict {
            field,
            committed: value,
        };
        self.verify_selected_catalog(catalog)?;
        if committed.host_activation.identity() != request.host_activation.identity() {
            return Err(conflict(
                "host",
                format!("{:?}", committed.host_activation.identity()),
            ));
        }
        if committed.bifrost_version != request.bifrost_version {
            return Err(conflict("version", committed.bifrost_version.to_string()));
        }
        let controls = |request: &SemanticModelActivationRequest| {
            let mut controls = request
                .controls
                .iter()
                .map(|control| format!("{control:?}"))
                .collect::<Vec<_>>();
            controls.sort();
            controls.dedup();
            controls
        };
        if controls(committed) != controls(request) {
            return Err(conflict("controls", format!("{:?}", committed.controls)));
        }
        if committed.limits != request.limits {
            return Err(conflict(
                "runtime limits",
                format!("{:?}", committed.limits),
            ));
        }
        let unscoped = |request: &SemanticModelActivationRequest| {
            let mut evidence = request
                .evidence
                .iter()
                .filter(|entry| {
                    DependencyPackEcosystem::from_activation_evidence(
                        &entry.language,
                        &entry.ecosystem,
                    )
                    .is_none()
                })
                .cloned()
                .collect::<Vec<_>>();
            evidence.sort();
            evidence.dedup();
            evidence
        };
        let requested = unscoped(request);
        if !requested.is_empty() && requested != unscoped(committed) {
            return Err(conflict(
                "unscoped evidence",
                format!("{:?}", unscoped(committed)),
            ));
        }
        let unscoped_expectations = |request: &SemanticModelActivationRequest| {
            let mut entries = request
                .approximate_standard_libraries
                .iter()
                .filter(|entry| {
                    DependencyPackEcosystem::from_activation_evidence(
                        &entry.language,
                        &entry.ecosystem,
                    )
                    .is_none()
                })
                .cloned()
                .collect::<Vec<_>>();
            entries.sort();
            entries.dedup();
            entries
        };
        let requested = unscoped_expectations(request);
        if !requested.is_empty() && requested != unscoped_expectations(committed) {
            return Err(conflict(
                "unscoped expectations",
                format!("{:?}", unscoped_expectations(committed)),
            ));
        }
        if let Some(requested) = persistence {
            match &self.persistence {
                Some((store, scope))
                    if Arc::ptr_eq(store, requested.store) && scope == requested.scope_id => {}
                old => {
                    return Err(conflict(
                        "store/scope",
                        format!(
                            "{:?}",
                            old.as_ref()
                                .map(|(store, scope)| (Arc::as_ptr(store), scope))
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn workspace(
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
        config: &AnalyzerConfig,
        sources: WorkspaceActivationSources<'_>,
        additional_evidence: &[SemanticModelActivationEvidence],
        release_selection: &crate::analyzer::semantic_model::SemanticModelReleaseSelection,
        selected: &[DependencyPackEcosystem],
        kind: DependencyPackPublicationKind,
    ) -> Result<Arc<Self>, CatalogError> {
        let previous = transaction
            .workspace()
            .analyzer()
            .snapshot_caches()
            .and_then(|caches| caches.semantic_models().selected_catalog_source());
        let previous = (kind == DependencyPackPublicationKind::Subset)
            .then_some(previous.as_deref())
            .flatten();
        let shipped =
            sources.intrinsic_shipped_models && semantic_model_catalog_bootstrap_configured();
        let (slice_evidence, controls) = assemble_workspace_activation_evidence(
            transaction.workspace(),
            &sources,
            additional_evidence,
            &[],
            shipped,
        );
        let request = semantic_model_activation_request(
            transaction.workspace(),
            additional_evidence.to_vec(),
            controls.clone(),
            release_selection.clone(),
        );
        let slice_request = semantic_model_activation_request(
            transaction.workspace(),
            slice_evidence,
            controls,
            release_selection.clone(),
        );
        if let Some(previous) = previous {
            previous.check_subset_binding(catalog, &request, None)?;
        }
        let effective = activation_config_with_source_toolchains(
            transaction.workspace(),
            config,
            sources.config,
        );
        let slices = workspace_dependency_slices(
            &effective,
            selected,
            &slice_request,
            previous.and_then(Self::dependency_slices),
        );
        let caller_slices = workspace_dependency_slices(
            &effective,
            selected,
            &request,
            previous.and_then(Self::dependency_slices),
        );
        let mut inputs = aggregate_dependency_inputs(
            request.clone().into(),
            &caller_slices,
            selected,
            previous.and_then(Self::recipe_inputs),
        );
        if let Some(previous) = previous
            && let SelectionRecipe::Workspace(previous) = &previous.recipe
        {
            inputs.request.evidence.extend(
                previous
                    .additional_evidence
                    .iter()
                    .filter(|evidence| {
                        !selected.iter().any(|ecosystem| {
                            DependencyPackEcosystem::from_activation_evidence(
                                &evidence.language,
                                &evidence.ecosystem,
                            ) == Some(*ecosystem)
                        })
                    })
                    .cloned(),
            );
        }
        inputs.request.evidence.sort();
        inputs.request.evidence.dedup();
        let persistence = previous.and_then(|previous| previous.persistence.clone());
        Ok(Self::capture(
            transaction.workspace().retention_budget(),
            catalog,
            SelectionRecipe::Workspace(Arc::new(WorkspaceSelection {
                slices,
                config: Box::new(
                    previous
                        .and_then(Self::dependency_default_config)
                        .unwrap_or(config)
                        .clone(),
                ),
                sources: OwnedWorkspaceSources::capture_selected(sources, selected, previous),
                additional_evidence: inputs.request.evidence,
                base_request: request,
                recompute: WorkspaceRecompute::Pinned,
            })),
            persistence,
        ))
    }

    pub(crate) fn session_default(
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
        config: &AnalyzerConfig,
        mut sources: WorkspaceActivationSources<'_>,
    ) -> Arc<Self> {
        sources.intrinsic_shipped_models = true;
        let shipped = semantic_model_catalog_bootstrap_configured();
        let (slice_evidence, controls) = assemble_workspace_activation_evidence(
            transaction.workspace(),
            &sources,
            &[],
            &[],
            shipped,
        );
        let request = semantic_model_activation_request(
            transaction.workspace(),
            vec![],
            controls.clone(),
            crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        );
        let slice_request = semantic_model_activation_request(
            transaction.workspace(),
            slice_evidence,
            controls,
            crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped,
        );
        let effective = activation_config_with_source_toolchains(
            transaction.workspace(),
            config,
            sources.config,
        );
        let slices = workspace_dependency_slices(
            &effective,
            &DependencyPackEcosystem::ALL,
            &slice_request,
            None,
        );
        Self::capture(
            transaction.workspace().retention_budget(),
            catalog,
            SelectionRecipe::Workspace(Arc::new(WorkspaceSelection {
                slices,
                config: Box::new(config.clone()),
                sources: OwnedWorkspaceSources::capture(sources),
                additional_evidence: vec![],
                base_request: request,
                recompute: WorkspaceRecompute::SessionDefault,
            })),
            None,
        )
    }

    pub(crate) fn explicit_legacy(
        transaction: &SemanticModelActivationTransaction<'_>,
        catalog: &SemanticPackCatalog,
        sources: WorkspaceActivationSources<'_>,
        explicit_evidence: &[SemanticModelActivationEvidence],
        request: &SemanticModelActivationRequest,
    ) -> Arc<Self> {
        let mut request = request.clone();
        request.evidence = explicit_evidence.to_vec();
        Self::capture(
            transaction.workspace().retention_budget(),
            catalog,
            SelectionRecipe::Legacy(Arc::new(LegacySelection {
                catalog_root: sources.catalog_root.to_owned(),
                workspace_model_root: sources.workspace_model_root.map(Path::to_owned),
                request,
            })),
            None,
        )
    }

    pub(crate) fn request(
        &self,
        workspace: &WorkspaceAnalyzer,
        evidence: Vec<SemanticModelActivationEvidence>,
        controls: Vec<SemanticModelActivationControl>,
        release_selection: crate::analyzer::semantic_model::SemanticModelReleaseSelection,
    ) -> SemanticModelActivationRequest {
        match &self.recipe {
            SelectionRecipe::Legacy(selection) => {
                let mut request = selection.request.clone();
                request.evidence = evidence;
                request
            }
            SelectionRecipe::Workspace(selection) => {
                let mut request = selection.base_request.clone();
                request.evidence = evidence;
                request.controls = controls;
                request.release_selection = release_selection;
                request
            }
            SelectionRecipe::Runtime(_) | SelectionRecipe::Dependencies(_) => {
                semantic_model_activation_request(workspace, evidence, controls, release_selection)
            }
        }
    }

    pub(crate) fn workspace_release_selection(
        &self,
    ) -> &crate::analyzer::semantic_model::SemanticModelReleaseSelection {
        match &self.recipe {
            SelectionRecipe::Workspace(selection) => &selection.base_request.release_selection,
            _ => {
                static UNSCOPED: crate::analyzer::semantic_model::SemanticModelReleaseSelection =
                    crate::analyzer::semantic_model::SemanticModelReleaseSelection::Unscoped;
                &UNSCOPED
            }
        }
    }

    pub(crate) fn coverage(
        &self,
        workspace: &WorkspaceAnalyzer,
        _config: Option<&WorkspacePacksConfig>,
        evidence: &[SemanticModelActivationEvidence],
    ) -> ReleaseCoverage {
        match &self.recipe {
            SelectionRecipe::Workspace(selection)
                if matches!(selection.recompute, WorkspaceRecompute::SessionDefault) =>
            {
                let config = self.config();
                workspace_release_coverage(workspace, config.as_ref(), evidence)
            }
            _ => ReleaseCoverage::WholeRelease,
        }
    }

    pub(crate) fn ecosystems(&self, workspace: &WorkspaceAnalyzer) -> Vec<DependencyPackEcosystem> {
        match &self.recipe {
            SelectionRecipe::Legacy(_) | SelectionRecipe::Runtime(_) => vec![],
            SelectionRecipe::Dependencies(selection) => {
                let languages = workspace.analyzer().languages();
                selection
                    .ecosystems
                    .iter()
                    .copied()
                    .filter(|e| e.languages().iter().any(|l| languages.contains(l)))
                    .collect()
            }
            SelectionRecipe::Workspace(selection) => {
                let languages = workspace.analyzer().languages();
                selection
                    .slices
                    .iter()
                    .map(|slice| slice.ecosystem)
                    .filter(|ecosystem| self.discovery_ecosystems().contains(ecosystem))
                    .filter(|ecosystem| {
                        ecosystem
                            .languages()
                            .iter()
                            .any(|language| languages.contains(language))
                    })
                    .collect()
            }
        }
    }

    fn config(&self) -> Option<WorkspacePacksConfig> {
        match &self.recipe {
            SelectionRecipe::Workspace(selection) => selection.sources.config.clone(),
            _ => None,
        }
    }

    fn reopen(&self) -> Result<SemanticPackCatalog, CatalogError> {
        let observed =
            brokk_bifrost_core::content_digest::file_identity(&self.root.join("catalog.db"))
                .map_err(|source| CatalogError::Io {
                    operation: "verify selected catalog database",
                    source,
                })?
                .and_then(|identity| identity.object_identity());
        if self.object_identity.is_none() || observed != self.object_identity {
            return Err(CatalogError::Integrity(format!(
                "selected catalog database at {} is missing, replaced or unverifiable",
                self.root.display()
            )));
        }
        let mut catalog =
            SemanticPackCatalog::open(&self.root, self.options.0, self.options.1.clone())?;
        if catalog.selected_object_identity() != self.object_identity {
            return Err(CatalogError::Integrity(
                "selected catalog database changed while reopening".into(),
            ));
        }
        catalog.restore_generated_root(self.generated_root.clone());
        catalog.replay_session_inputs(&self.session_inputs)?;
        Ok(catalog)
    }

    pub(crate) fn prepare_initial<'activation, 'owner>(
        transaction: &'activation SemanticModelActivationTransaction<'owner>,
        catalog: Arc<SemanticPackCatalog>,
        config: &AnalyzerConfig,
        sources: WorkspaceActivationSources<'_>,
        selected: Option<&[DependencyPackEcosystem]>,
    ) -> Result<PreparedSelectedCatalogRefresh<'activation, 'owner>, WorkspaceActivationError> {
        let source = Self::session_default(transaction, &catalog, config, sources);
        let capability = Arc::new(WorkspaceActivationUpdateSource::new(
            Arc::clone(&catalog),
            vec![],
            source.config().as_ref(),
            transaction.workspace().retention_budget(),
        )?);
        let remembered = match transaction.remember_catalog_source(Arc::clone(&source)) {
            Err(error @ CatalogError::ActivationBindingConflict { .. }) => return Err(error.into()),
            remembered => remembered,
        };
        transaction.retain_catalog_capability(capability)?;
        remembered?;
        Ok(PreparedSelectedCatalogRefresh {
            catalog,
            plan: SelectedCatalogRefreshPlan {
                transaction,
                source,
                selected: selected.map(<[_]>::to_vec),
            },
        })
    }

    pub(crate) fn prepare<'activation, 'owner>(
        &self,
        transaction: &'activation SemanticModelActivationTransaction<'owner>,
        selected: Option<&[DependencyPackEcosystem]>,
        previous_capability: Option<&WorkspaceActivationUpdateSource>,
    ) -> Result<PreparedSelectedCatalogRefresh<'activation, 'owner>, WorkspaceActivationError> {
        let (mut catalog, recipe) = match &self.recipe {
            SelectionRecipe::Workspace(selection) => {
                let mut fresh = (**selection).clone();
                if matches!(fresh.recompute, WorkspaceRecompute::SessionDefault) {
                    fresh.sources.config = load_workspace_packs_config_for_catalog_root(
                        transaction.workspace().analyzer().project(),
                        &fresh.sources.catalog_root,
                    )
                    .map_err(|error| WorkspaceActivationError::ShippedModels(error.to_string()))?;
                }
                if matches!(fresh.recompute, WorkspaceRecompute::SessionDefault) {
                    let (_, controls) = assemble_workspace_activation_evidence(
                        transaction.workspace(),
                        &fresh.sources.borrowed(),
                        &[],
                        &[],
                        false,
                    );
                    fresh.base_request.controls = controls;
                    fresh.base_request.evidence = fresh.additional_evidence.clone();
                    let effective = activation_config_with_source_toolchains(
                        transaction.workspace(),
                        &fresh.config,
                        fresh.sources.config.as_ref(),
                    );
                    let scope = selected.unwrap_or(&DependencyPackEcosystem::ALL);
                    fresh.sources = OwnedWorkspaceSources::capture_selected(
                        fresh.sources.borrowed(),
                        scope,
                        selected.map(|_| self),
                    );
                    fresh.slices = workspace_dependency_slices(
                        &effective,
                        scope,
                        &fresh.base_request,
                        selected.map(|_| selection.slices.as_slice()),
                    );
                }
                let catalog = if matches!(fresh.recompute, WorkspaceRecompute::SessionDefault)
                    && fresh
                        .sources
                        .config
                        .as_ref()
                        .and_then(WorkspacePacksConfig::catalog)
                        != selection
                            .sources
                            .config
                            .as_ref()
                            .and_then(WorkspacePacksConfig::catalog)
                {
                    open_workspace_semantic_pack_catalog(
                        transaction.workspace(),
                        &fresh.sources.catalog_root,
                        fresh.sources.config.as_ref(),
                        self.options.0,
                        self.options.1.clone(),
                    )?
                } else {
                    self.reopen()?
                };
                if selected.is_some() {
                    self.check_subset_binding(&catalog, &fresh.base_request, self.persistence())?;
                }
                (catalog, SelectionRecipe::Workspace(Arc::new(fresh)))
            }
            _ => (self.reopen()?, self.recipe.clone()),
        };
        if let Some(capability) = previous_capability {
            catalog.inherit_ephemeral_root(&capability.catalog);
        }
        let source = Self::capture(
            transaction.workspace().retention_budget(),
            &catalog,
            recipe,
            self.persistence.clone(),
        );
        source.validation()?;
        Ok(PreparedSelectedCatalogRefresh {
            catalog: Arc::new(catalog),
            plan: SelectedCatalogRefreshPlan {
                transaction,
                source,
                selected: selected.map(<[_]>::to_vec),
            },
        })
    }

    pub(crate) fn refresh(
        &self,
        transaction: &SemanticModelActivationTransaction<'_>,
        selected: Option<&[DependencyPackEcosystem]>,
        previous_capability: Option<&WorkspaceActivationUpdateSource>,
    ) -> Result<SelectedCatalogRefresh, WorkspaceActivationError> {
        let completed = self
            .prepare(transaction, selected, previous_capability)?
            .install()?
            .complete()?;
        let metadata = completed.metadata;
        Ok(SelectedCatalogRefresh {
            catalog: completed.catalog,
            activation: completed.activation,
            config: metadata.config,
            ecosystems: metadata.ecosystems,
            bootstrap: metadata.bootstrap,
            activation_read: metadata.activation_read,
        })
    }
}

// Slots own question inputs, independently of whether discovery runs. The
// captured packs document alone decides discovery eligibility during replay.
pub(super) fn workspace_dependency_slices(
    config: &AnalyzerConfig,
    selected: &[DependencyPackEcosystem],
    request: &SemanticModelActivationRequest,
    previous: Option<&[SelectedDependencyActivationInputs]>,
) -> Vec<SelectedDependencyActivationInputs> {
    dependency_slices(
        config,
        selected,
        DependencyPackLimits::default(),
        &request.clone().into(),
        previous,
    )
}

fn dependency_slices(
    config: &AnalyzerConfig,
    selected: &[DependencyPackEcosystem],
    limits: DependencyPackLimits,
    inputs: &ActivationInputs,
    previous: Option<&[SelectedDependencyActivationInputs]>,
) -> Vec<SelectedDependencyActivationInputs> {
    let config = Arc::new(config.clone());
    let mut slices = Vec::with_capacity(selected.len());
    for ecosystem in selected {
        let mut owned = inputs.clone();
        owned.request.evidence.retain(|evidence| {
            DependencyPackEcosystem::from_activation_evidence(
                &evidence.language,
                &evidence.ecosystem,
            ) == Some(*ecosystem)
        });
        owned
            .request
            .approximate_standard_libraries
            .retain(|entry| {
                DependencyPackEcosystem::from_activation_evidence(&entry.language, &entry.ecosystem)
                    == Some(*ecosystem)
            });
        owned.preparation_failures.retain(|failure| {
            ecosystem
                .languages()
                .iter()
                .any(|language| language.config_label() == failure.dependency.evidence.language)
        });
        if *ecosystem != DependencyPackEcosystem::Cargo {
            owned.rust_cargo_graph = None;
        }
        slices.push(SelectedDependencyActivationInputs {
            ecosystem: *ecosystem,
            config: Arc::clone(&config),
            limits,
            inputs: Arc::new(owned),
        });
    }
    SelectedDependencyActivationInputs::replace_subset(previous.unwrap_or_default(), slices)
}

fn aggregate_dependency_inputs(
    mut inputs: ActivationInputs,
    slices: &[SelectedDependencyActivationInputs],
    selected: &[DependencyPackEcosystem],
    previous: Option<&ActivationInputs>,
) -> ActivationInputs {
    if previous.is_some() {
        inputs.request.evidence.retain(|entry| {
            selected.iter().any(|ecosystem| {
                DependencyPackEcosystem::from_activation_evidence(&entry.language, &entry.ecosystem)
                    == Some(*ecosystem)
            })
        });
        inputs
            .request
            .approximate_standard_libraries
            .retain(|entry| {
                selected.iter().any(|ecosystem| {
                    DependencyPackEcosystem::from_activation_evidence(
                        &entry.language,
                        &entry.ecosystem,
                    ) == Some(*ecosystem)
                })
            });
    }
    inputs.request.evidence.retain(|evidence| {
        !slices.iter().any(|slice| {
            DependencyPackEcosystem::from_activation_evidence(
                &evidence.language,
                &evidence.ecosystem,
            ) == Some(slice.ecosystem)
        })
    });
    inputs
        .request
        .approximate_standard_libraries
        .retain(|entry| {
            !slices.iter().any(|slice| {
                DependencyPackEcosystem::from_activation_evidence(&entry.language, &entry.ecosystem)
                    == Some(slice.ecosystem)
            })
        });
    if let Some(previous) = previous {
        inputs.request.evidence.extend(
            previous
                .request
                .evidence
                .iter()
                .filter(|evidence| {
                    !selected.iter().any(|ecosystem| {
                        DependencyPackEcosystem::from_activation_evidence(
                            &evidence.language,
                            &evidence.ecosystem,
                        ) == Some(*ecosystem)
                    })
                })
                .cloned(),
        );
        inputs.request.approximate_standard_libraries.extend(
            previous
                .request
                .approximate_standard_libraries
                .iter()
                .filter(|entry| {
                    !selected.iter().any(|ecosystem| {
                        DependencyPackEcosystem::from_activation_evidence(
                            &entry.language,
                            &entry.ecosystem,
                        ) == Some(*ecosystem)
                    })
                })
                .cloned(),
        );
    }
    for slice in slices {
        inputs
            .request
            .evidence
            .extend(slice.inputs.request.evidence.iter().cloned());
        inputs.request.approximate_standard_libraries.extend(
            slice
                .inputs
                .request
                .approximate_standard_libraries
                .iter()
                .cloned(),
        );
        inputs
            .preparation_failures
            .extend(slice.inputs.preparation_failures.iter().cloned());
        if slice.ecosystem == DependencyPackEcosystem::Cargo {
            inputs.rust_cargo_graph = slice.inputs.rust_cargo_graph.clone();
        }
    }
    inputs.finalize_request();
    inputs
}

fn selected_scope(
    configured: &[DependencyPackEcosystem],
    selected: Option<&[DependencyPackEcosystem]>,
) -> Vec<DependencyPackEcosystem> {
    configured
        .iter()
        .copied()
        .filter(|e| selected.is_none_or(|scope| scope.contains(e)))
        .collect()
}

impl<'activation, 'owner> SelectedCatalogRefreshPlan<'activation, 'owner> {
    fn publication_kind(&self) -> DependencyPackPublicationKind {
        if self.selected.is_some() {
            DependencyPackPublicationKind::Subset
        } else {
            DependencyPackPublicationKind::Full
        }
    }

    fn install(
        self,
        catalog: Arc<SemanticPackCatalog>,
    ) -> Result<InstalledSelectedCatalogRefresh<'activation, 'owner>, WorkspaceActivationError>
    {
        let transaction = self.transaction;
        let result = self.install_owned(catalog);
        if let Err(error) = &result {
            transaction.setup_failed(error);
        }
        result
    }

    fn complete_directly(
        self,
        catalog: Arc<SemanticPackCatalog>,
    ) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        let transaction = self.transaction;
        let result = self.complete_directly_owned(catalog);
        if let Err(error) = &result {
            transaction.setup_failed(error);
        }
        result
    }

    fn complete_directly_owned(
        self,
        catalog: Arc<SemanticPackCatalog>,
    ) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        let completion = match &self.source.recipe {
            SelectionRecipe::Runtime(_) | SelectionRecipe::Legacy(_) => {
                return self.install_owned(catalog)?.complete_owned();
            }
            SelectionRecipe::Dependencies(selection) => {
                let scope = selected_scope(&selection.ecosystems, self.selected.as_deref());
                RefreshCompletion::Dependencies {
                    selection: Arc::clone(selection),
                    scope,
                    handoff: None,
                }
            }
            SelectionRecipe::Workspace(_) => {
                let scope = self
                    .selected
                    .clone()
                    .unwrap_or_else(|| DependencyPackEcosystem::ALL.to_vec());
                RefreshCompletion::Workspace {
                    scope,
                    handoff: None,
                }
            }
        };
        self.transaction
            .remember_catalog_source(Arc::clone(&self.source))?;
        self.transaction.retain_catalog_capability(Arc::new(
            WorkspaceActivationUpdateSource::new_with_release_selection(
                Arc::clone(&catalog),
                vec![],
                self.source.workspace_release_selection().clone(),
                None,
                self.source.config().as_ref(),
                self.transaction.workspace().retention_budget(),
            )?,
        ))?;
        self.transaction.begin_selection();
        InstalledSelectedCatalogRefresh {
            release_selection: self.source.workspace_release_selection().clone(),
            release_bundle_witness: None,
            plan: self,
            catalog,
            completion,
            jdk_alias_outcomes: None,
            registration_evidence: vec![],
            pending_acquisitions: vec![],
            shipped_pack_acquisition_pending: None,
        }
        .complete_owned()
    }

    fn install_owned(
        self,
        catalog: Arc<SemanticPackCatalog>,
    ) -> Result<InstalledSelectedCatalogRefresh<'activation, 'owner>, WorkspaceActivationError>
    {
        self.transaction
            .remember_catalog_source(Arc::clone(&self.source))?;
        // Pin the verified catalog before installation or acquisition can fail.
        self.transaction.retain_catalog_capability(Arc::new(
            WorkspaceActivationUpdateSource::new_with_release_selection(
                Arc::clone(&catalog),
                vec![],
                self.source.workspace_release_selection().clone(),
                None,
                self.source.config().as_ref(),
                self.transaction.workspace().retention_budget(),
            )?,
        ))?;
        self.transaction.begin_selection();
        let mut jdk_alias_outcomes = None;
        let mut registration_evidence = vec![];
        let mut release_selection = self.source.workspace_release_selection().clone();
        let mut release_bundle_witness = None;
        let mut pending_acquisitions = vec![];
        let mut shipped_pack_acquisition_pending = None;
        let completion = match &self.source.recipe {
            SelectionRecipe::Runtime(selection) => {
                self.transaction
                    .acquire_active_semantic_models_with_evidence(
                        &catalog,
                        self.source.persistence(),
                        &selection.inputs.request,
                        selection.dependency_evidence.as_deref(),
                        &self.transaction.cancellation(),
                    );
                RefreshCompletion::Settled(None)
            }
            SelectionRecipe::Dependencies(selection) => {
                let scope = selected_scope(&selection.ecosystems, self.selected.as_deref());
                let installed = self
                    .transaction
                    .activate_installed_dependency_packs_with_inputs(
                        &selection.config,
                        &scope,
                        DependencyPackWorkspaceContext {
                            catalog: &catalog,
                            persistence: self.source.persistence(),
                            activation: &selection.inputs.request,
                            limits: selection.limits,
                            cancellation: &self.transaction.cancellation(),
                        },
                        Some(&selection.inputs),
                        self.publication_kind(),
                    );
                let InstalledDependencyPackActivationOutcome {
                    outcome,
                    pending,
                    discovery_handoff,
                } = installed;
                jdk_alias_outcomes = extract_jdk_alias_outcomes(&outcome.ecosystems);
                if pending.is_empty() {
                    RefreshCompletion::Settled(None)
                } else {
                    pending_acquisitions = pending;
                    RefreshCompletion::Dependencies {
                        selection: Arc::clone(selection),
                        scope,
                        handoff: discovery_handoff,
                    }
                }
            }
            SelectionRecipe::Legacy(selection) => {
                if let Some(pending) = shipped_semantic_packs_pending() {
                    shipped_pack_acquisition_pending = Some(pending);
                    RefreshCompletion::Legacy(Arc::clone(selection))
                } else {
                    let activation = selection.activate(self.transaction, &catalog)?;
                    registration_evidence = activation.registration_evidence.clone();
                    RefreshCompletion::Settled(Some(Box::new(activation)))
                }
            }
            SelectionRecipe::Workspace(selection) => {
                // This is the operation selector, not discovery eligibility.
                // The prelude derives eligible ecosystems from the recipe's
                // slices. A whole replay remains Full even for zero slices.
                let scope = self
                    .selected
                    .clone()
                    .unwrap_or_else(|| DependencyPackEcosystem::ALL.to_vec());
                let shipped = selection
                    .sources
                    .intrinsic_shipped_models
                    .then(shipped_semantic_packs_pending)
                    .flatten();
                if let Some(pending) = shipped {
                    shipped_pack_acquisition_pending = Some(pending);
                    RefreshCompletion::Workspace {
                        scope,
                        handoff: None,
                    }
                } else {
                    match with_workspace_publication_retry(
                        self.transaction,
                        &catalog,
                        &self.transaction.cancellation(),
                        &scope,
                        None,
                        |receipt, _| {
                            self.source.with_workspace_operation(|config, sources, evidence| {
                                activate_selected_installed_workspace_semantic_sources_in_catalog_owned(
                                    receipt,
                                    self.transaction.workspace(),
                                    self.transaction,
                                    config,
                                    &catalog,
                                    sources,
                                    evidence,
                                    self.source.workspace_release_selection(),
                                    &self.transaction.cancellation(),
                                    &scope,
                                )
                            })
                        },
                    )? {
                        None => RefreshCompletion::Settled(None),
                        Some(installed) => {
                            jdk_alias_outcomes = extract_jdk_alias_outcomes(
                                &installed.activation.outcome.ecosystems,
                            );
                            registration_evidence =
                                installed.activation.registration_evidence.clone();
                            release_selection = installed.activation.release_selection.clone();
                            release_bundle_witness =
                                installed.activation.release_bundle_witness.clone();
                            if installed.pending.is_empty() {
                                RefreshCompletion::Settled(Some(Box::new(installed.activation)))
                            } else {
                                pending_acquisitions = installed.pending;
                                RefreshCompletion::Workspace {
                                    scope,
                                    handoff: installed.discovery_handoff,
                                }
                            }
                        }
                    }
                }
            }
        };
        Ok(InstalledSelectedCatalogRefresh {
            plan: self,
            catalog,
            completion,
            jdk_alias_outcomes,
            registration_evidence,
            release_selection,
            release_bundle_witness,
            pending_acquisitions,
            shipped_pack_acquisition_pending,
        })
    }
}

impl InstalledSelectedCatalogRefresh<'_, '_> {
    pub fn catalog(&self) -> &Arc<SemanticPackCatalog> {
        &self.catalog
    }

    pub fn requires_completion(&self) -> bool {
        !matches!(self.completion, RefreshCompletion::Settled(_))
    }

    pub fn metadata(&self) -> SelectedCatalogRefreshMetadata {
        SelectedCatalogRefreshMetadata {
            config: self.plan.source.config(),
            ecosystems: self
                .plan
                .source
                .ecosystems(self.plan.transaction.workspace()),
            jdk_alias_outcomes: self.jdk_alias_outcomes.clone(),
            registration_evidence: self.registration_evidence.clone(),
            release_selection: self.release_selection.clone(),
            release_bundle_witness: self.release_bundle_witness.clone(),
            pending_acquisitions: self.pending_acquisitions.clone(),
            shipped_pack_acquisition_pending: self.shipped_pack_acquisition_pending.clone(),
            bootstrap: self.plan.transaction.computed_bootstrap(),
            activation_read: self.plan.transaction.read(),
        }
    }

    pub fn complete(self) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        let transaction = self.plan.transaction;
        self.complete_on(transaction)
    }

    /// Complete the configured stage on `transaction` (which may belong to a
    /// freshly cloned pack-activation candidate so an already-installed interim
    /// snapshot keeps its own publication untouched, #13570).
    pub fn complete_on(
        self,
        transaction: &SemanticModelActivationTransaction<'_>,
    ) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        if !std::ptr::eq(
            transaction.workspace() as *const _,
            self.plan.transaction.workspace() as *const _,
        ) {
            let setup = transaction
                .remember_catalog_source(Arc::clone(&self.plan.source))
                .and_then(|()| {
                    let capability = WorkspaceActivationUpdateSource::new_with_release_selection(
                        Arc::clone(&self.catalog),
                        vec![],
                        self.plan.source.workspace_release_selection().clone(),
                        None,
                        self.plan.source.config().as_ref(),
                        transaction.workspace().retention_budget(),
                    )?;
                    transaction.retain_catalog_capability(Arc::new(capability))
                });
            if let Err(error) = setup {
                let error = WorkspaceActivationError::from(error);
                transaction.setup_failed(&error);
                return Err(error);
            }
        }
        let result = self.complete_owned_on(transaction);
        if let Err(error) = &result {
            transaction.setup_failed(error);
        }
        result
    }

    fn complete_owned(self) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        let transaction = self.plan.transaction;
        self.complete_owned_on(transaction)
    }

    fn complete_owned_on(
        self,
        transaction: &SemanticModelActivationTransaction<'_>,
    ) -> Result<CompletedSelectedCatalogRefresh, WorkspaceActivationError> {
        let mut metadata = self.metadata();
        let (activation, dependency_jdk_alias_outcomes) = match self.completion {
            RefreshCompletion::Settled(activation) => {
                (activation.map(|activation| *activation), None)
            }
            RefreshCompletion::Legacy(selection) => {
                (Some(selection.activate(transaction, &self.catalog)?), None)
            }
            RefreshCompletion::Workspace { scope, handoff } => (
                with_workspace_publication_retry(
                    transaction,
                    &self.catalog,
                    &transaction.cancellation(),
                    &scope,
                    handoff,
                    |receipt, handoff| {
                        self.plan.source.with_workspace_operation(|config, sources, evidence| {
                            activate_selected_workspace_semantic_sources_in_catalog_with_handoff_owned(
                                receipt,
                                transaction.workspace(),
                                transaction,
                                config,
                                &self.catalog,
                                sources,
                                evidence,
                                self.plan.source.workspace_release_selection(),
                                &transaction.cancellation(),
                                &scope,
                                handoff,
                            )
                        })
                    },
                )?,
                None,
            ),
            RefreshCompletion::Dependencies {
                selection,
                scope,
                handoff,
            } => {
                let outcome = transaction.activate_dependency_packs_with_inputs(
                    &selection.config,
                    &scope,
                    DependencyPackWorkspaceContext {
                        catalog: &self.catalog,
                        persistence: self.plan.source.persistence(),
                        activation: &selection.inputs.request,
                        limits: selection.limits,
                        cancellation: &transaction.cancellation(),
                    },
                    Some(&selection.inputs),
                    self.plan.publication_kind(),
                    handoff,
                    None,
                );
                (None, extract_jdk_alias_outcomes(&outcome.ecosystems))
            }
        };
        if let Some(activation) = activation.as_ref() {
            metadata.jdk_alias_outcomes =
                extract_jdk_alias_outcomes(&activation.outcome.ecosystems);
        } else if dependency_jdk_alias_outcomes.is_some() {
            metadata.jdk_alias_outcomes = dependency_jdk_alias_outcomes;
        }
        metadata.registration_evidence = activation
            .as_ref()
            .map(|activation| activation.registration_evidence.clone())
            .unwrap_or_default();
        if let Some(activation) = activation.as_ref() {
            metadata.release_selection = activation.release_selection.clone();
            metadata.release_bundle_witness = activation.release_bundle_witness.clone();
        }
        metadata.pending_acquisitions.clear();
        metadata.shipped_pack_acquisition_pending = None;
        metadata.bootstrap = transaction.computed_bootstrap();
        metadata.activation_read = transaction.read();
        Ok(CompletedSelectedCatalogRefresh {
            catalog: self.catalog,
            activation,
            metadata,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn selection(catalog: &SemanticPackCatalog) -> Arc<SelectedCatalogSource> {
        let request = SemanticModelActivationRequest {
            host_activation: crate::analyzer::semantic_model::HostActivationContext::library_none(),
            release_selection: Default::default(),
            bifrost_version: semver::Version::parse(env!("CARGO_PKG_VERSION")).unwrap(),
            approximate_standard_libraries: vec![],
            evidence: vec![],
            controls: vec![],
            limits: Default::default(),
        };
        SelectedCatalogSource::runtime(
            catalog,
            &request,
            None,
            None,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024),
        )
    }

    // Replacing the catalog renames its directory while the store is open.
    // Windows refuses that rename, so the replacement cannot occur there.
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: selecting an already opened catalog recorded a replacement database's identity"
    )]
    fn selected_witness_belongs_to_the_original_open() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("catalog");
        let original =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        let original_witness = original.selected_object_identity();
        std::fs::rename(&root, temp.path().join("retired")).unwrap();
        let replacement =
            SemanticPackCatalog::open(&root, CatalogOpenMode::ReadWrite, CatalogOptions::default())
                .unwrap();
        assert_ne!(original_witness, replacement.selected_object_identity());
        // Selection occurs after replacement, while the original connection lives.
        let selected = selection(&original);
        assert_eq!(selected.object_identity, original_witness);
        assert!(
            selected
                .reopen()
                .err()
                .unwrap()
                .to_string()
                .contains("replaced")
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14377: refresh dropped the default opener's machine generated-cache attachment"
    )]
    fn reopening_preserves_the_selected_generated_cache_attachment() {
        let temp = tempfile::tempdir().unwrap();
        let mut original = SemanticPackCatalog::open(
            &temp.path().join("catalog"),
            CatalogOpenMode::ReadWrite,
            CatalogOptions::default(),
        )
        .unwrap();
        let generated = temp.path().join("generated");
        original.restore_generated_root(Some(generated.clone()));
        let selected = selection(&original);
        let reopened = selected.reopen().unwrap();
        assert_eq!(
            reopened.selected_generated_root(),
            Some(generated.as_path())
        );
    }
}
