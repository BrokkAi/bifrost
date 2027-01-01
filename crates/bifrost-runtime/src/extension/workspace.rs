use super::typestate::{
    TypestateFindingKind as WireTypestateFindingKind, typestate_request_digest,
};
use super::*;
use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::ProcedureControlDependenceStop;
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractObject, AccessPathRoot, ObjectCardinality, ProcedureHandle, ProgramPointHandle,
    ReturnTransferKind, SemanticCallSite, ValueId, WorkspaceIcfgProvider,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    CandidateCoverage, EvidenceCompleteness, MoveInvalidation, OracleCallContext,
    ProcedureSemantics, ProofStatus, SemanticBudget, SemanticBudgetExceeded, SemanticLocator,
    SemanticOutcome, SemanticRequest, SemanticWork, SourceMappingId, TransferKind,
    TransferOperation, ValueFlowEndpoint, ValueFlowOracle, ValueFlowRelationKind,
    ValuePreservation, WorkspaceSemanticOracle,
    cfg_algorithms::derive_procedure_control_dependence,
};
use brokk_bifrost_analysis::analyzer::tree_identity::{HostExternalContext, TreeScope};
use brokk_bifrost_analysis::analyzer::{
    AnalyzerConfig, AnalyzerQueryScope, InformationTier, Project, ProjectFile,
    SemanticIrEnsureOutcome, WorkspaceAnalyzer, common::language_for_file,
};
use brokk_bifrost_analysis::path_normalization::NormalizePath;
use brokk_bifrost_analysis::revision_input::image::{RevisionImageProject, RevisionObjectDatabase};
use brokk_bifrost_analysis::revision_input::tree_builder::{OversizedSourceFile, SavedDiskCapture};
use brokk_bifrost_flow_lib::dataflow::{
    DataflowRequest, SemanticInputStatus, SolverBudget, SolverTermination, SolverWork,
    SummaryReadRecorder, SummaryWitnessStepKind, WitnessReconstructionLimits,
};
use brokk_bifrost_flow_lib::typestate::{
    BoundTypestateSubjectSpec, CompiledProtocol, ProductionTypestateExecutionContext,
    ProtocolEventKey, ProtocolExpectationKey, ProtocolSpec, ProtocolStateKey,
    TypestateBindingContext, TypestateBindingPlan, TypestateBindingQuality,
    TypestateEventBindingSpec, TypestateFinding, TypestateFindingCertainty, TypestateFindingKind,
    TypestateFindingLimits, TypestateInitialSeedSpec, TypestateObjectRole,
    TypestateObservationSite, TypestateSubjectClassKey, TypestateSubjectKey,
    TypestateTerminalBindingSpec, TypestateUncertainty,
};
use brokk_bifrost_flow_lib::{FlowWorkspaceState, value_flow::ValueFlowCarrier};
use brokk_bifrost_rql_api::{
    CodeQueryCompletion, CodeQueryExecutionLimits, execute_workspace_request_with_cancellation,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fmt, path::PathBuf, sync::Arc};

/// Where a workspace's analyzer store lives for the lifetime of one open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionPersistenceMode {
    /// An in-memory store discarded when the workspace drops. The default, so
    /// existing consumers keep their behavior.
    #[default]
    Ephemeral,
    /// The engine's persistent store (`.bifrost/cache` at the primary
    /// repository root), so extracted facts survive reopen and are shared
    /// with other sessions and linked worktrees of the same checkout.
    Persisted,
}

/// Evidence of the persistence decision one open actually made.
///
/// `engaged` reports what the built store is, not what the caller asked for, so
/// a host reads the decision as data instead of inferring it from timing. The
/// engine no longer degrades: a persisted request over a project with no
/// persistence root fails the open with a guided error, so a successful
/// persisted open always reports `Persisted` and a `cache_db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionStoreReport {
    pub requested: ExtensionPersistenceMode,
    pub engaged: ExtensionPersistenceMode,
    /// The on-disk store the workspace answers from, present exactly when
    /// `engaged` is [`ExtensionPersistenceMode::Persisted`]. For a linked
    /// worktree this is the primary checkout's shared database.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_db: Option<Box<str>>,
    /// Degradation record. Retained for wire stability and always empty now
    /// that the engine fails a persisted request it cannot honor instead of
    /// quietly serving an in-memory store.
    pub diagnostics: Box<[ExtensionDiagnostic]>,
}

#[derive(Debug, Clone)]
pub struct ExtensionWorkspaceOptions {
    pub roots: Vec<PathBuf>,
    pub analyzer_config: AnalyzerConfig,
    pub limits: ExtensionLimits,
    pub persistence: ExtensionPersistenceMode,
}
impl ExtensionWorkspaceOptions {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            roots: vec![root.into()],
            analyzer_config: AnalyzerConfig::default(),
            limits: ExtensionLimits::default(),
            persistence: ExtensionPersistenceMode::default(),
        }
    }
    /// Opt this open into the engine's persistent store.
    pub fn persisted(mut self) -> Self {
        self.persistence = ExtensionPersistenceMode::Persisted;
        self
    }
}

#[derive(Debug)]
pub enum ExtensionWorkspaceError {
    InvalidRoots(Box<str>),
    Project(Box<str>),
    Analyzer(Box<str>),
    /// A requested persistent store could not be opened (permissions, a
    /// corrupt database, ...). Deliberately not a silent fallback to the
    /// in-memory store: every other persisted entry point propagates this,
    /// and answering from a cold store while reporting persistence would
    /// misstate the evidence.
    Store(Box<str>),
}
impl fmt::Display for ExtensionWorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        super::fmt_debug(self, f)
    }
}
impl std::error::Error for ExtensionWorkspaceError {}
#[derive(Debug)]
pub enum ExtensionError {
    Compatibility(ExtensionCompatibilityError),
    StaleGeneration {
        expected: WorkspaceGeneration,
        actual: WorkspaceGeneration,
    },
    InvalidRequest(Box<str>),
    Execution(Box<str>),
}
impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        super::fmt_debug(self, f)
    }
}
impl std::error::Error for ExtensionError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageCapabilityReport {
    pub language: Box<str>,
    pub control_flow: CapabilitySupport,
    pub value_dependence: CapabilitySupport,
    /// Typestate is not reachable from this surface yet; the explicit
    /// `Unsupported` row lets extensions distinguish "unsupported here"
    /// from "does not exist" (issue #2328).
    #[serde(default = "CapabilitySupport::unsupported")]
    pub typestate: CapabilitySupport,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationCapability {
    pub id: ExtensionCapabilityId,
    pub stability: ApiStability,
    pub support: CapabilitySupport,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionCapabilityReport {
    pub generation: WorkspaceGeneration,
    pub languages: Box<[LanguageCapabilityReport]>,
    pub operations: Box<[OperationCapability]>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionWorkspaceDescription {
    pub api: ExtensionApiVersion,
    pub generation: WorkspaceGeneration,
    /// Comparison identity for analyzed workspace content. The derivation does
    /// not add the absolute root or package version; different roots agree
    /// when their literal analyzer configurations agree. Path-bearing configs
    /// can still differ, and this does not replace the local, store-scoped
    /// `generation`.
    pub content_identity: WorkspaceContentIdentity,
    pub capabilities: ExtensionCapabilityReport,
    pub store: ExtensionStoreReport,
    /// Information tiers crossed while the analyzer was constructed by open.
    /// This is separate from per-operation reports, whose scopes begin only
    /// after the workspace exists.
    #[serde(default)]
    pub open_tiers: ExtensionTierReport,
    /// Workspace files excluded from analysis at open time (for example
    /// binary content refused by the source reader). Recorded
    /// so an extension can distinguish "present but not analyzed" from
    /// "absent"; an empty slice means every listed file was acquired.
    #[serde(default)]
    pub open_diagnostics: Box<[ExtensionDiagnostic]>,
}

pub struct ExtensionWorkspace {
    generation: WorkspaceGeneration,
    content_identity: WorkspaceContentIdentity,
    capabilities: ExtensionCapabilityReport,
    store: ExtensionStoreReport,
    open_tiers: ExtensionTierReport,
    open_diagnostics: Box<[ExtensionDiagnostic]>,
    analyzer: WorkspaceAnalyzer,
    flow_state: FlowWorkspaceState,
}

impl ExtensionWorkspace {
    pub(crate) fn project(&self) -> &dyn Project {
        self.analyzer.analyzer().project()
    }

    pub fn open(
        options: ExtensionWorkspaceOptions,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<Self, ExtensionWorkspaceError> {
        if options.roots.len() != 1 {
            return Err(ExtensionWorkspaceError::InvalidRoots(
                "API version 1 requires exactly one workspace root".into(),
            ));
        }
        let root = options.roots[0].canonicalize().map_err(|error| {
            ExtensionWorkspaceError::Project(error.to_string().into_boxed_str())
        })?;
        let alternates: Vec<_> = brokk_bifrost_analysis::gitblob::discover(&root)
            .map(|repo| vec![repo.commondir().join("objects")])
            .unwrap_or_default();
        let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&alternates).map_err(
            |error| ExtensionWorkspaceError::Project(error.to_string().into_boxed_str()),
        )?);
        let capture =
            SavedDiskCapture::capture(&root, &objects, options.limits.values().source_bytes)
                .map_err(|error| {
                    if let Some(oversized) = error
                        .get_ref()
                        .and_then(|cause| cause.downcast_ref::<OversizedSourceFile>())
                    {
                        return ExtensionWorkspaceError::Project(
                            format!(
                                "source exceeds extension open limit: {}",
                                oversized.rel_path.display()
                            )
                            .into_boxed_str(),
                        );
                    }
                    ExtensionWorkspaceError::Project(error.to_string().into_boxed_str())
                })?;
        let persistence_root = match options.persistence {
            ExtensionPersistenceMode::Persisted => Some(root.clone()),
            ExtensionPersistenceMode::Ephemeral => None,
        };
        let image = RevisionImageProject::from_tree(
            objects,
            capture.tree_oid,
            root.clone(),
            TreeScope::Whole,
            HostExternalContext {
                host_root: Some(root),
                ..Default::default()
            },
            capture.omissions,
            persistence_root,
        )
        .map_err(|error| ExtensionWorkspaceError::Project(error.to_string().into_boxed_str()))?;
        let blob_identities = image.blob_identities();
        let project: Arc<dyn Project> = Arc::new(image);
        let files = project.all_files_shared().map_err(|error| {
            ExtensionWorkspaceError::Project(error.to_string().into_boxed_str())
        })?;
        let (identities, open_diagnostics) = workspace_identities_for(
            project.as_ref(),
            &files,
            &options.analyzer_config,
            options.limits.values().source_bytes as usize,
        )?;
        let (analyzer, build_tier_access) = match options.persistence {
            ExtensionPersistenceMode::Ephemeral => {
                WorkspaceAnalyzer::build_ephemeral_with_tier_access_footgun(
                    Arc::clone(&project),
                    options.analyzer_config.clone(),
                    retention_budget,
                    Some(Arc::clone(&blob_identities)),
                )
                .map_err(|error| {
                    ExtensionWorkspaceError::Analyzer(error.to_string().into_boxed_str())
                })?
            }
            ExtensionPersistenceMode::Persisted => {
                WorkspaceAnalyzer::build_persisted_with_tier_access(
                    Arc::clone(&project),
                    options.analyzer_config.clone(),
                    retention_budget,
                    Some(blob_identities),
                )
                .map_err(|error| {
                    ExtensionWorkspaceError::Store(error.to_string().into_boxed_str())
                })?
            }
        };
        // Report the store the build actually produced rather than echoing the
        // request, so the persistence decision surfaces as data. The engine is
        // strict: a persisted build that cannot find a persistence root errors
        // out above rather than returning an in-memory store, so a persisted
        // request that got here has a store path.
        let store = match options.persistence {
            ExtensionPersistenceMode::Persisted => {
                let path = analyzer.persisted_store_path().expect(
                    "a persisted build reaching here has a store path: the engine rejects a \
                     persisted request over a project with no persistence root",
                );
                // The store opens through a canonicalized directory, which
                // Windows spells verbatim (`\\?\C:\...`). Report the
                // ordinary spelling the project root uses, so the path compares
                // with and displays like every other workspace path.
                let path = path.normalize();
                ExtensionStoreReport {
                    requested: ExtensionPersistenceMode::Persisted,
                    engaged: ExtensionPersistenceMode::Persisted,
                    cache_db: Some(path.to_string_lossy().into_owned().into_boxed_str()),
                    diagnostics: Box::new([]),
                }
            }
            ExtensionPersistenceMode::Ephemeral => ExtensionStoreReport {
                requested: ExtensionPersistenceMode::Ephemeral,
                engaged: ExtensionPersistenceMode::Ephemeral,
                cache_db: None,
                diagnostics: Box::new([]),
            },
        };
        let open_tiers = ExtensionTierReport {
            syntax: build_tier_access.tier_access_count(InformationTier::Syntax) as u64,
            imports: build_tier_access.tier_access_count(InformationTier::Imports) as u64,
            supertypes: build_tier_access.tier_access_count(InformationTier::Supertypes) as u64,
            usage_graph: build_tier_access.tier_access_count(InformationTier::UsageGraph) as u64,
        };
        // Every semantic operation on this surface -- control flow, value
        // dependence, and typestate -- is served by the same per-file
        // execution-semantics provider, so all three rows are derived from
        // whether this workspace actually has one for that language's files.
        // Deriving beats a second hand-maintained table, which is what #2328
        // found wrong with the operation list in the first place.
        let mut semantic_languages = std::collections::BTreeSet::new();
        for file in files.iter() {
            if analyzer.program_semantics_provider_for_file(file).is_some() {
                semantic_languages.insert(language_for_file(file));
            }
        }
        let languages = analyzer
            .analyzer()
            .languages()
            .into_iter()
            .map(|language| {
                let served = semantic_languages.contains(&language);
                LanguageCapabilityReport {
                    language: format!("{language:?}")
                        .to_ascii_lowercase()
                        .into_boxed_str(),
                    control_flow: if served {
                        CapabilitySupport::Partial
                    } else {
                        CapabilitySupport::Unsupported
                    },
                    // `Partial` for derived operations: the lowering is
                    // present, and how much of it a given procedure supports is
                    // reported per request rather than promised here.
                    value_dependence: if served {
                        CapabilitySupport::Partial
                    } else {
                        CapabilitySupport::Unsupported
                    },
                    typestate: if served {
                        CapabilitySupport::Partial
                    } else {
                        CapabilitySupport::Unsupported
                    },
                }
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let capabilities = ExtensionCapabilityReport {
            generation: identities.generation.clone(),
            languages,
            // Projected from the one published-surface table so the report and
            // `negotiate_extension_api` cannot disagree (#2328).
            operations: PUBLISHED_OPERATIONS
                .iter()
                .map(|operation| OperationCapability {
                    id: capability(operation.id),
                    stability: operation.stability,
                    support: operation.support,
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        };
        Ok(Self {
            generation: identities.generation,
            content_identity: identities.content_identity,
            capabilities,
            store,
            open_tiers,
            open_diagnostics: open_diagnostics.into_boxed_slice(),
            analyzer,
            flow_state: FlowWorkspaceState::new(),
        })
    }
    pub fn generation(&self) -> &WorkspaceGeneration {
        &self.generation
    }
    /// Returns the portable identity of this open workspace's frozen content.
    ///
    /// The identity hashes normalized workspace source, the literal analyzer
    /// configuration representation, and a manually versioned content domain;
    /// it does not add the absolute root or package version. External
    /// dependency bytes are represented separately by artifact manifest
    /// dependency fingerprints.
    pub fn content_identity(&self) -> &WorkspaceContentIdentity {
        &self.content_identity
    }
    pub fn capabilities(&self) -> &ExtensionCapabilityReport {
        &self.capabilities
    }
    pub fn store(&self) -> &ExtensionStoreReport {
        &self.store
    }
    /// Diagnostics recorded while acquiring workspace source at open time
    /// (currently: files skipped for non-UTF-8 content). Empty when every
    /// listed file was acquired.
    pub fn open_diagnostics(&self) -> &[ExtensionDiagnostic] {
        &self.open_diagnostics
    }

    /// Information tiers crossed while constructing this workspace.
    ///
    /// This report is complete when [`Self::open`] returns and is independent
    /// from the per-operation tier reports returned by later requests.
    pub fn open_tiers(&self) -> ExtensionTierReport {
        self.open_tiers
    }
    pub fn describe(&self) -> ExtensionWorkspaceDescription {
        ExtensionWorkspaceDescription {
            api: EXTENSION_API_VERSION,
            generation: self.generation.clone(),
            content_identity: self.content_identity.clone(),
            capabilities: self.capabilities.clone(),
            store: self.store.clone(),
            open_tiers: self.open_tiers,
            open_diagnostics: self.open_diagnostics.clone(),
        }
    }
    fn validate(
        &self,
        compatibility: &ExtensionCompatibility,
        expected: &WorkspaceGeneration,
    ) -> Result<(), ExtensionError> {
        negotiate_extension_api(compatibility).map_err(ExtensionError::Compatibility)?;
        if expected != &self.generation {
            return Err(ExtensionError::StaleGeneration {
                expected: expected.clone(),
                actual: self.generation.clone(),
            });
        }
        Ok(())
    }
    pub fn structural_query(
        &self,
        request: StructuralRequest,
        cancellation: &ExtensionCancellation,
    ) -> Result<ExtensionOutcome<StructuralResult>, ExtensionError> {
        self.validate(&request.compatibility, &request.expected_generation)?;
        let values = request.limits.values();
        if cancellation.is_cancelled() {
            return Ok(make_outcome(
                None,
                ExtensionCompletion::Cancelled,
                &self.generation,
                &ExtensionLimits::default(),
                "structural.query",
                ApiStability::Stable,
                ExtensionWork::default(),
            ));
        }
        let limits = CodeQueryExecutionLimits {
            max_pipeline_rows: values.result_items as usize,
            max_scanned_source_bytes: values.source_bytes as usize,
            max_scanned_files: values.semantic_files as usize,
            ..Default::default()
        };
        // Same reason as in `semantic_relations`: the rung report is only
        // truthful for work that ran under a scope this surface holds (#2414).
        let scope =
            AnalyzerQueryScope::with_cancellation(self.analyzer.analyzer(), cancellation.token());
        let response = execute_workspace_request_with_cancellation(
            &self.analyzer,
            &self.flow_state,
            &request.query,
            limits,
            cancellation.token(),
        );
        let result = response.result().ok_or_else(|| {
            ExtensionError::InvalidRequest("explain requests do not produce structural rows".into())
        })?;
        let completion = match result.completion() {
            CodeQueryCompletion::Complete => ExtensionCompletion::Complete,
            CodeQueryCompletion::ProvenSubset { .. } => ExtensionCompletion::Unproven,
            CodeQueryCompletion::Incomplete { .. } => ExtensionCompletion::Truncated {
                limit: "structural_execution".into(),
            },
            CodeQueryCompletion::Cancelled => ExtensionCompletion::Cancelled,
            CodeQueryCompletion::Invalid { .. } => {
                return Err(ExtensionError::InvalidRequest(
                    "invalid structural query".into(),
                ));
            }
        };
        let items = result
            .results
            .iter()
            .map(|item| serde_json::to_value(item).expect("query result item serializes"))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let value = StructuralResult { items };
        let work = ExtensionWork {
            result_items: value.items.len() as u64,
            result_bytes: serde_json::to_vec(&value)
                .map(|bytes| bytes.len() as u64)
                .unwrap_or(0),
            ..Default::default()
        };
        Ok(with_tiers(
            make_outcome(
                Some(value),
                completion,
                &self.generation,
                &request.limits,
                "structural.query",
                ApiStability::Stable,
                work,
            ),
            &scope,
        ))
    }
    pub fn semantic_relations(
        &self,
        request: SemanticRelationRequest,
        cancellation: &ExtensionCancellation,
    ) -> Result<ExtensionOutcome<SemanticRelationSnapshot>, ExtensionError> {
        self.validate(&request.compatibility, &request.expected_generation)?;
        request
            .validate()
            .map_err(|error| ExtensionError::InvalidRequest(error.to_string().into()))?;
        let stability = ApiStability::Experimental { since_minor: 0 };
        let operation = if request
            .relations
            .contains(&SemanticRelationKind::ValueDependence)
        {
            "experimental.semantic.value_dependence"
        } else {
            "experimental.semantic.control_flow"
        };
        if cancellation.is_cancelled() {
            return Ok(make_outcome(
                None,
                ExtensionCompletion::Cancelled,
                &self.generation,
                &ExtensionLimits::default(),
                operation,
                stability,
                ExtensionWork::default(),
            ));
        }
        let unsupported = match (&request.scope, request.direction) {
            (SemanticRelationScope::File, _) => Some("semantic_relations.scope.file"),
            (SemanticRelationScope::BoundedCalls { .. }, _) => {
                Some("semantic_relations.scope.bounded_calls")
            }
            (SemanticRelationScope::Procedure, SemanticDirection::Outgoing) => {
                Some("semantic_relations.direction.outgoing")
            }
            (SemanticRelationScope::Procedure, SemanticDirection::Incoming) => {
                Some("semantic_relations.direction.incoming")
            }
            (SemanticRelationScope::Procedure, SemanticDirection::Both) => None,
        };
        if let Some(reason) = unsupported {
            return Ok(make_outcome(
                None,
                ExtensionCompletion::Unsupported {
                    capability: capability(reason),
                },
                &self.generation,
                &ExtensionLimits::default(),
                operation,
                stability,
                ExtensionWork::default(),
            ));
        }
        let Some(SemanticSeed::Source { span: seed }) = request.seeds.first() else {
            return Err(ExtensionError::InvalidRequest(
                "stable-node seeds require a prior snapshot resolver".into(),
            ));
        };
        // One request boundary around every analyzer read this snapshot makes:
        // it shares request memoization across the whole operation (the #1181
        // fix shape) and, because tier crossings are recorded on every open
        // scope, it is what makes the rung report below observable (#2414).
        let scope =
            AnalyzerQueryScope::with_cancellation(self.analyzer.analyzer(), cancellation.token());
        let root = self.analyzer.analyzer().project().root();
        let file = ProjectFile::new(root.to_path_buf(), seed.path.as_str());
        if self
            .analyzer
            .program_semantics_provider_for_file(&file)
            .is_none()
        {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    ExtensionCompletion::Unsupported {
                        capability: capability(operation),
                    },
                    &self.generation,
                    &ExtensionLimits::default(),
                    operation,
                    stability,
                    ExtensionWork::default(),
                ),
                &scope,
            ));
        }
        let values = request.limits;
        let mut budget_limits = SemanticBudget::default().limits();
        budget_limits.source_bytes = usize::try_from(values.max_source_bytes).unwrap_or(usize::MAX);
        let mut budget = SemanticBudget::new(budget_limits)
            .expect("validated source limit preserves positive semantic budget limits");
        let source = self
            .analyzer
            .analyzer()
            .project()
            .read_source_snapshot(&file)
            .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?;
        if let Some((completion, work)) = refuse_source_over_budget(&budget, source.source()) {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    completion,
                    &self.generation,
                    &ExtensionLimits::default(),
                    operation,
                    stability,
                    work,
                ),
                &scope,
            ));
        }
        let mut semantic_request = SemanticRequest::new(&mut budget, cancellation.token());
        let materialized = self
            .analyzer
            .materialize_program_semantics(&file, &mut semantic_request)
            .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?;
        let completion = semantic_completion(&materialized);
        let source_bytes = materialized.work().source_bytes as u64;
        let Some(artifact) = materialized.available_value() else {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    completion,
                    &self.generation,
                    &ExtensionLimits::default(),
                    operation,
                    stability,
                    ExtensionWork {
                        source_bytes,
                        ..Default::default()
                    },
                ),
                &scope,
            ));
        };
        let seed_start = u32::try_from(seed.start_utf8_byte)
            .map_err(|_| ExtensionError::InvalidRequest("seed byte offset exceeds u32".into()))?;
        let procedure = artifact
            .procedures()
            .iter()
            .filter(|procedure| {
                let span = procedure.locator().anchor().span();
                span.start_byte() <= seed_start && seed_start <= span.end_byte()
            })
            .min_by_key(|procedure| {
                procedure.locator().anchor().span().end_byte()
                    - procedure.locator().anchor().span().start_byte()
            });
        let Some(procedure) = procedure else {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    ExtensionCompletion::Unknown,
                    &self.generation,
                    &ExtensionLimits::default(),
                    operation,
                    stability,
                    ExtensionWork::default(),
                ),
                &scope,
            ));
        };
        let wants_value = request
            .relations
            .contains(&SemanticRelationKind::ValueDependence);
        // Caller-supplied dimensions this derivation actually exhausted, in the
        // order they were hit. Kept as data rather than one boolean so the
        // result can name the limit to raise (#2412).
        let mut exhausted = ExhaustedBudgets::default();
        if procedure.points().len() > values.max_nodes as usize {
            exhausted.record("max_nodes", SemanticRelationBoundaryKind::NodeLimit);
        }
        if procedure.control_edges().len() > values.max_edges as usize {
            exhausted.record("max_edges", SemanticRelationBoundaryKind::EdgeLimit);
        }
        // Anchors are derived over *every* point of the procedure, in document
        // order, before the node budget is applied: an occurrence ordinal must
        // be a property of the procedure's own text, not of how many nodes this
        // particular request happened to be allowed to emit.
        let anchors = semantic_node_anchors(procedure, source.source());
        let nodes = procedure
            .points()
            .iter()
            .take(values.max_nodes as usize)
            .enumerate()
            .map(|(local_id, point)| {
                let mapping = procedure
                    .source_mapping(point.source)
                    .expect("validated semantic source mapping");
                let span = mapping.locator.anchor().span();
                let anchor = &anchors[local_id];
                SemanticNodeOccurrence {
                    local_id: local_id as u32,
                    stable_id: stable_semantic_id(&SemanticNodeAnchor {
                        path: seed.path.as_str(),
                        owner: &anchor.owner,
                        slice: &anchor.slice,
                        occurrence_ordinal: anchor.occurrence_ordinal,
                    }),
                    call_context: Box::new([]),
                    span: SourceSpan {
                        path: seed.path.clone(),
                        start_utf8_byte: span.start_byte() as u64,
                        end_utf8_byte: span.end_byte() as u64,
                    },
                    role: "program_point".into(),
                }
            })
            .collect::<Vec<_>>();
        let source_span = |mapping_id| semantic_source_span(procedure, &seed.path, mapping_id);
        let edge_evidence = |edge: &brokk_bifrost_analysis::analyzer::semantic::ControlEdge| {
            let evidence = procedure
                .evidence_row(edge.evidence)
                .expect("validated control-edge evidence");
            let completeness = match &evidence.completeness {
                brokk_bifrost_analysis::analyzer::semantic::EvidenceCompleteness::Complete => {
                    SemanticRelationCompleteness::Complete
                }
                brokk_bifrost_analysis::analyzer::semantic::EvidenceCompleteness::Partial(
                    reason,
                ) => SemanticRelationCompleteness::Partial {
                    reason: reason.clone(),
                },
            };
            SemanticEvidence {
                kind: "control_edge".into(),
                mappings: std::iter::once(source_span(edge.source))
                    .chain(evidence.sources.iter().copied().map(source_span))
                    .collect(),
                proof: SemanticProof::Proven,
                completeness,
            }
        };
        let mut edges = Vec::new();
        if request
            .relations
            .contains(&SemanticRelationKind::ControlFlow)
        {
            edges.extend(
                procedure
                    .control_edges()
                    .iter()
                    .filter(|edge| {
                        edge.source_point.index() < values.max_nodes as usize
                            && edge.target_point.index() < values.max_nodes as usize
                    })
                    .map(|edge| SemanticRelationEdge {
                        source: edge.source_point.index() as u32,
                        target: edge.target_point.index() as u32,
                        kind: SemanticRelationKind::ControlFlow,
                        subtype: Some(edge.kind.label().into()),
                        detail: SemanticRelationDetail::Generic,
                        proof: SemanticProof::Proven,
                        completeness: SemanticRelationCompleteness::Complete,
                        evidence: vec![edge_evidence(edge)].into_boxed_slice(),
                    }),
            );
        }
        let mut relation_boundaries = Vec::new();
        let mut algorithm_work = 0_u64;
        if request
            .relations
            .contains(&SemanticRelationKind::ControlDependence)
        {
            // A caller's own work limit is not an execution failure: exhausting
            // it is an answer about that limit, reported as the exhausted
            // dimension rather than as an error (#2412).
            let dependence = match derive_procedure_control_dependence(
                procedure,
                usize::try_from(values.max_traversal_steps).unwrap_or(usize::MAX),
                cancellation.token(),
            ) {
                Ok(dependence) => Some(dependence),
                Err(ProcedureControlDependenceStop::ExceededBudget { .. }) => {
                    exhausted.record(
                        "max_traversal_steps",
                        SemanticRelationBoundaryKind::TraversalStepLimit,
                    );
                    None
                }
                Err(ProcedureControlDependenceStop::Cancelled) => {
                    return Ok(with_tiers(
                        make_outcome(
                            None,
                            ExtensionCompletion::Cancelled,
                            &self.generation,
                            &ExtensionLimits::default(),
                            operation,
                            stability,
                            ExtensionWork::default(),
                        ),
                        &scope,
                    ));
                }
                Err(ProcedureControlDependenceStop::Failed(message)) => {
                    return Err(ExtensionError::Execution(message));
                }
            };
            if let Some(dependence) = dependence {
                algorithm_work = (dependence.node_visits + dependence.edge_visits) as u64;
                edges.extend(dependence.rows.iter().filter_map(|(edge_id, governed)| {
                    let edge = procedure.control_edge(*edge_id)?;
                    (edge.source_point.index() < values.max_nodes as usize
                        && governed.index() < values.max_nodes as usize)
                        .then(|| SemanticRelationEdge {
                            source: edge.source_point.index() as u32,
                            target: governed.index() as u32,
                            kind: SemanticRelationKind::ControlDependence,
                            subtype: Some(edge.kind.label().into()),
                            detail: SemanticRelationDetail::Generic,
                            proof: SemanticProof::Proven,
                            completeness: SemanticRelationCompleteness::Complete,
                            evidence: vec![edge_evidence(edge)].into_boxed_slice(),
                        })
                }));
                relation_boundaries.extend(dependence.non_exiting_regions.iter().map(|region| {
                    SemanticRelationBoundary {
                        kind: SemanticRelationBoundaryKind::NonExitingRegion,
                        at: region.first().map(|point| point.index() as u32),
                        relations: vec![SemanticRelationKind::ControlDependence].into_boxed_slice(),
                        message: format!(
                            "{} live program points cannot reach a procedure exit",
                            region.len()
                        )
                        .into_boxed_str(),
                        evidence: Box::new([]),
                        omission_causes: Box::new([]),
                        reason_summary: None,
                    }
                }));
            }
        }
        if wants_value {
            let procedure_handle = artifact
                .procedure_handle(procedure.id())
                .expect("selected procedure belongs to the materialized artifact");
            let oracle = WorkspaceSemanticOracle::with_limits(
                &self.analyzer,
                brokk_bifrost_analysis::analyzer::semantic::OracleLimits::default(),
            );
            let outcome = oracle
                .procedure_relations(
                    &procedure_handle,
                    &OracleCallContext::empty(),
                    &mut semantic_request,
                )
                .map_err(|error| ExtensionError::Execution(error.to_string().into()))?;
            if let Some(snapshot) = outcome.available_value() {
                if snapshot.relations().len() > values.max_value_dependence_edges as usize {
                    exhausted.record(
                        "max_value_dependence_edges",
                        SemanticRelationBoundaryKind::EdgeLimit,
                    );
                }
                // Non-exhaustive candidate coverage is a property of what the
                // value-flow analysis could see, not of any caller limit: it is
                // a frontier, and raising every budget returns it again.
                if snapshot.coverage() != CandidateCoverage::Exhaustive {
                    let semantic_gaps = snapshot
                        .procedure()
                        .semantics()
                        .logical_gaps()
                        .filter(|logical| {
                            let gap = logical.base;
                            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::gap_impacts_value_flow(
                                gap,
                            ) && !snapshot.gap_is_discharged(logical.key())
                        })
                        .map(|logical| {
                            let gap = logical.base;
                            let evidence = procedure
                                .evidence_row(gap.evidence)
                                .expect("validated semantic-gap evidence");
                            SemanticGapReason {
                                capability: gap.capability.label().into(),
                                kind: gap.kind.label().into(),
                                impacts: gap
                                    .impacts
                                    .iter()
                                    .map(|impact| impact.label().into())
                                    .collect(),
                                subject: gap.subject.label().into(),
                                detail: gap.detail.as_ref().into(),
                                span: source_span(gap.source),
                                evidence: SemanticEvidence {
                                    kind: "semantic_gap".into(),
                                    mappings: evidence
                                        .sources
                                        .iter()
                                        .copied()
                                        .map(source_span)
                                        .collect(),
                                    proof: match &evidence.proof {
                                        ProofStatus::Proven => SemanticProof::Proven,
                                        ProofStatus::Unproven(reason) => {
                                            SemanticProof::Unproven {
                                                reason: reason.clone(),
                                            }
                                        }
                                    },
                                    completeness: match &evidence.completeness {
                                        EvidenceCompleteness::Complete => {
                                            SemanticRelationCompleteness::Complete
                                        }
                                        EvidenceCompleteness::Partial(reason) => {
                                            SemanticRelationCompleteness::Partial {
                                                reason: reason.clone(),
                                            }
                                        }
                                    },
                                },
                            }
                        })
                        .collect::<Vec<_>>();
                    let omission_causes = snapshot
                        .omission_causes()
                        .iter()
                        .map(|cause| match cause {
                            brokk_bifrost_analysis::analyzer::semantic::oracle::value_flow::ValueFlowOmissionCause::UntransportedReturnMember => {
                                SemanticRelationOmissionCause::UntransportedReturnMember
                            }
                            brokk_bifrost_analysis::analyzer::semantic::oracle::value_flow::ValueFlowOmissionCause::RecapturedCaptureSlot => {
                                SemanticRelationOmissionCause::RecapturedCaptureSlot
                            }
                        })
                        .collect::<Vec<_>>()
                        .into_boxed_slice();
                    assert!(omission_causes.is_empty() || snapshot.relations_may_be_missing());
                    relation_boundaries.push(SemanticRelationBoundary {
                        kind: SemanticRelationBoundaryKind::MissingSemantics,
                        at: None,
                        relations: vec![SemanticRelationKind::ValueDependence].into_boxed_slice(),
                        message: "value-flow candidate coverage is not exhaustive".into(),
                        evidence: Box::new([]),
                        omission_causes,
                        reason_summary: if semantic_gaps.is_empty() {
                            None
                        } else {
                            Some(
                                SemanticGapReasonSummary::new(semantic_gaps).map_err(|error| {
                                    ExtensionError::Execution(error.to_string().into_boxed_str())
                                })?,
                            )
                        },
                    });
                }
                for relation in snapshot
                    .relations()
                    .iter()
                    .take(values.max_value_dependence_edges as usize)
                {
                    let point_index = relation.point().id().index();
                    let Some(point_node) = nodes.get(point_index) else {
                        continue;
                    };
                    let source = value_occurrence(
                        relation.source.clone(),
                        point_node,
                        relation.event_index(),
                        true,
                    )?;
                    let target = value_occurrence(
                        relation.target.clone(),
                        point_node,
                        relation.event_index(),
                        false,
                    )?;
                    let proof = match relation.proof {
                        ProofStatus::Proven => SemanticProof::Proven,
                        _ => SemanticProof::Unproven {
                            reason: "semantic value-flow proof is incomplete".into(),
                        },
                    };
                    let completeness = match relation.completeness {
                        EvidenceCompleteness::Complete => SemanticRelationCompleteness::Complete,
                        _ => SemanticRelationCompleteness::Partial {
                            reason: "semantic value-flow evidence is incomplete".into(),
                        },
                    };
                    edges.push(SemanticRelationEdge {
                        source: point_index as u32,
                        target: point_index as u32,
                        kind: SemanticRelationKind::ValueDependence,
                        subtype: None,
                        detail: SemanticRelationDetail::ValueDependence {
                            subtypes: vec![value_subtype(relation.kind)].into_boxed_slice(),
                            source,
                            target,
                            may: if matches!(proof, SemanticProof::Proven) {
                                ValueDependenceMayStatus::Proven
                            } else {
                                ValueDependenceMayStatus::Unproven
                            },
                            transfer: relation
                                .transfer
                                .map(|transfer| {
                                    value_transfer_detail(
                                        transfer,
                                        procedure,
                                        &seed.path,
                                        &point_node.stable_id,
                                    )
                                })
                                .transpose()?,
                        },
                        proof: proof.clone(),
                        completeness: completeness.clone(),
                        evidence: vec![SemanticEvidence {
                            kind: "semantic_value_flow".into(),
                            mappings: vec![point_node.span.clone()].into_boxed_slice(),
                            proof,
                            completeness,
                        }]
                        .into_boxed_slice(),
                    });
                }
            }
        }
        let derived_edge_count = edges.len();
        edges.truncate(values.max_edges as usize);
        if derived_edge_count > values.max_edges as usize {
            exhausted.record("max_edges", SemanticRelationBoundaryKind::EdgeLimit);
        }
        let work = ExtensionWork {
            semantic_nodes: nodes.len() as u64,
            semantic_edges: edges.len() as u64,
            source_bytes,
            traversal_steps: algorithm_work,
            ..Default::default()
        };
        let request_digest = request_digest(&request)
            .map_err(|error| ExtensionError::InvalidRequest(error.to_string().into()))?;
        // A boundary per exhausted dimension, each naming its own limit: the
        // consumer's question is "which number do I raise?", and one synthetic
        // `NodeLimit` saying "node or edge" could not answer it (#2412).
        let mut boundaries = exhausted
            .dimensions
            .iter()
            .map(|dimension| SemanticRelationBoundary {
                kind: dimension.kind,
                at: None,
                relations: request.relations.clone(),
                message: format!("{} exhausted", dimension.limit).into_boxed_str(),
                evidence: Box::new([]),
                omission_causes: Box::new([]),
                reason_summary: None,
            })
            .collect::<Vec<_>>();
        // Frontier boundaries are carried alongside, never folded into the
        // budget verdict: a genuine analysis frontier is the same answer at
        // every budget, so it must not report as truncation.
        let frontier_kinds = distinct_kinds(&relation_boundaries);
        boundaries.extend(relation_boundaries);
        // Precedence when both occurred: budget-bounded wins, because it is the
        // caller-actionable state. The frontier boundaries stay in the snapshot.
        let (status, snapshot_completion) = match (exhausted.dimensions.first(), frontier_kinds) {
            (Some(dimension), _) => (
                SemanticRelationStatus::BudgetBounded,
                ExtensionCompletion::Truncated {
                    limit: dimension.limit.into(),
                },
            ),
            (None, kinds) if !kinds.is_empty() => (
                SemanticRelationStatus::FrontierBounded,
                ExtensionCompletion::FrontierBounded { kinds },
            ),
            (None, _) => (SemanticRelationStatus::Complete, completion),
        };
        let snapshot = SemanticRelationSnapshot::try_new(
            self.generation.clone(),
            request_digest,
            status,
            nodes,
            edges,
            boundaries,
        )
        .map_err(|error| ExtensionError::Execution(error.to_string().into()))?;
        Ok(with_tiers(
            make_outcome(
                Some(snapshot),
                snapshot_completion,
                &self.generation,
                &ExtensionLimits::default(),
                operation,
                stability,
                work,
            ),
            &scope,
        ))
    }

    /// Answer one bounded typestate question about one procedure.
    ///
    /// The caller owns the automaton and every binding: the protocol document
    /// is compiled for this request only, and each observation is a source span
    /// the caller chose. That keeps the boundary handle-free, which is what
    /// made the internal registration model unusable here, and it keeps the
    /// answer bounded -- the analysis root is one procedure, the solver runs
    /// under the request's own budget, and finding and witness retention are
    /// caller limits rather than engine defaults.
    pub fn typestate_check(
        &self,
        request: TypestateRequest,
        cancellation: &ExtensionCancellation,
    ) -> Result<ExtensionOutcome<TypestateSnapshot>, ExtensionError> {
        self.validate(&request.compatibility, &request.expected_generation)?;
        request
            .validate()
            .map_err(|error| ExtensionError::InvalidRequest(error.to_string().into()))?;
        let stability = ApiStability::Experimental { since_minor: 1 };
        let operation = TYPESTATE_OPERATION;
        let echoed = ExtensionLimits::default();
        if !matches!(request.scope, SemanticRelationScope::Procedure) {
            return Err(ExtensionError::InvalidRequest(
                "typestate serves the procedure scope only in this API version".into(),
            ));
        }
        if cancellation.is_cancelled() {
            return Ok(make_outcome(
                None,
                ExtensionCompletion::Cancelled,
                &self.generation,
                &echoed,
                operation,
                stability,
                ExtensionWork::default(),
            ));
        }
        let request_digest = typestate_request_digest(&request)
            .map_err(|error| ExtensionError::Execution(error.to_string().into()))?;
        // Compile before any analysis: an automaton that does not compile is a
        // request error, and rejecting it here keeps a hostile document cheap.
        let protocol_bytes = serde_json::to_vec(&request.protocol)
            .map_err(|error| ExtensionError::InvalidRequest(error.to_string().into()))?;
        let protocol = ProtocolSpec::from_json(&protocol_bytes)
            .map_err(|error| {
                ExtensionError::InvalidRequest(
                    format!("invalid typestate protocol document: {error}").into(),
                )
            })?
            .compile()
            .map_err(|error| {
                ExtensionError::InvalidRequest(
                    format!("typestate protocol does not compile: {error}").into(),
                )
            })?;
        let protocol_hash = StableDigest::parse(protocol.hash().to_string())
            .expect("a protocol hash renders as lower-hex SHA-256");

        let project_root = self.analyzer.analyzer().project().root();
        let seed_path = request.subject.acquisition.path.clone();
        let file = ProjectFile::new(project_root.to_path_buf(), seed_path.as_str());
        let provider = self.analyzer.program_semantics_provider_for_file(&file);
        if provider.is_some() {
            // The production typestate solver reads persisted call-control and
            // footprint coverage for the root and every reached procedure. A
            // cold workspace must prepare those rows before the solve or the
            // first request loses coverage the cache would otherwise hold.
            // Build-phase lowering uses its own token; the request token only
            // bounds the wait.
            let languages = self
                .analyzer
                .analyzer()
                .languages()
                .into_iter()
                .collect::<Vec<_>>();
            let build_cancellation = CancellationToken::new();
            match self
                .analyzer
                .ensure_resolution_for_languages(
                    &languages,
                    &build_cancellation,
                    cancellation.token(),
                )
                .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?
            {
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_) => {}
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Cancelled
                | brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::StillPreparing {
                    ..
                } => {
                    return Ok(make_outcome(
                        None,
                        ExtensionCompletion::Cancelled,
                        &self.generation,
                        &echoed,
                        operation,
                        stability,
                        ExtensionWork::default(),
                    ));
                }
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::NotPrepared {
                    cause,
                    missing_count,
                } => {
                    return Err(ExtensionError::Execution(
                        format!(
                            "{} before typestate check",
                            cause.files_message(missing_count)
                        )
                        .into_boxed_str(),
                    ));
                }
            }
            let outcome = self
                .analyzer
                .ensure_semantic_ir_for_languages(
                    &languages,
                    &build_cancellation,
                    cancellation.token(),
                )
                .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?;
            match outcome {
                SemanticIrEnsureOutcome::Ready(_) => {}
                SemanticIrEnsureOutcome::Cancelled
                | SemanticIrEnsureOutcome::StillPreparing { .. } => {
                    return Ok(make_outcome(
                        None,
                        ExtensionCompletion::Cancelled,
                        &self.generation,
                        &echoed,
                        operation,
                        stability,
                        ExtensionWork::default(),
                    ));
                }
                SemanticIrEnsureOutcome::NotPrepared { missing_count } => {
                    return Err(ExtensionError::Execution(
                        format!(
                            "semantic IR is not prepared for {missing_count} file(s) before typestate check"
                        )
                        .into_boxed_str(),
                    ));
                }
            }
        }
        // One request boundary around every analyzer read, for the same reason
        // `semantic_relations` opens one: shared request memoization, and a
        // tier report that is only truthful for work under an open scope.
        let scope =
            AnalyzerQueryScope::with_cancellation(self.analyzer.analyzer(), cancellation.token());
        if provider.is_none() {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    ExtensionCompletion::Unsupported {
                        capability: capability(operation),
                    },
                    &self.generation,
                    &echoed,
                    operation,
                    stability,
                    ExtensionWork::default(),
                ),
                &scope,
            ));
        }

        let values = request.limits;
        let mut budget_limits = SemanticBudget::default().limits();
        budget_limits.source_bytes = usize::try_from(values.max_source_bytes).unwrap_or(usize::MAX);
        let mut budget = SemanticBudget::new(budget_limits)
            .expect("a validated source limit preserves positive semantic budget limits");
        let source = self
            .analyzer
            .analyzer()
            .project()
            .read_source_snapshot(&file)
            .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?;
        if let Some((completion, work)) = refuse_source_over_budget(&budget, source.source()) {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    completion,
                    &self.generation,
                    &echoed,
                    operation,
                    stability,
                    work,
                ),
                &scope,
            ));
        }
        drop(source);
        let materialized = {
            let mut semantic_request = SemanticRequest::new(&mut budget, cancellation.token());
            self.analyzer
                .materialize_program_semantics(&file, &mut semantic_request)
                .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?
        };
        let materialize_completion = semantic_completion(&materialized);
        let source_bytes = materialized.work().source_bytes as u64;
        let Some(artifact) = materialized.available_value() else {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    materialize_completion,
                    &self.generation,
                    &echoed,
                    operation,
                    stability,
                    ExtensionWork {
                        source_bytes,
                        ..Default::default()
                    },
                ),
                &scope,
            ));
        };
        let acquisition = &request.subject.acquisition;
        let acquisition_start = u32::try_from(acquisition.start_utf8_byte).map_err(|_| {
            ExtensionError::InvalidRequest("acquisition byte offset exceeds u32".into())
        })?;
        let procedure = artifact
            .procedures()
            .iter()
            .filter(|procedure| {
                let span = procedure.locator().anchor().span();
                span.start_byte() <= acquisition_start && acquisition_start <= span.end_byte()
            })
            .min_by_key(|procedure| {
                procedure.locator().anchor().span().end_byte()
                    - procedure.locator().anchor().span().start_byte()
            });
        let Some(procedure) = procedure else {
            return Ok(with_tiers(
                make_outcome(
                    None,
                    ExtensionCompletion::Unknown,
                    &self.generation,
                    &echoed,
                    operation,
                    stability,
                    ExtensionWork {
                        source_bytes,
                        ..Default::default()
                    },
                ),
                &scope,
            ));
        };
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("a materialized artifact owns every procedure it lists");
        let bindings = lower_typestate_bindings(&protocol, &request, procedure, &root)
            .map_err(|error| ExtensionError::InvalidRequest(error.into()))?;

        let solver_limits = clamp_solver_work(values.max_solver_steps);
        let summaries = self.flow_state.typestate_summaries(&self.analyzer);
        let summary_reads = SummaryReadRecorder::new(self.analyzer.analyzer());
        let icfg = WorkspaceIcfgProvider::new(&self.analyzer);
        let mut solver_budget = SolverBudget::new(solver_limits);
        let mut dataflow_request = DataflowRequest::new(&mut solver_budget, cancellation.token());
        let solved = brokk_bifrost_flow_lib::engine::engine()
            .solve_typestate_with_production_summaries(
                summaries.as_ref(),
                &summary_reads,
                &root,
                &[],
                &icfg,
                &icfg,
                Some(&self.analyzer),
                ProductionTypestateExecutionContext::Workspace,
                &protocol,
                &bindings,
                &mut budget,
                &mut dataflow_request,
            )
            .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?;

        let mut boundaries: Vec<TypestateBoundary> = Vec::new();
        match solved.result().result().termination() {
            SolverTermination::FixedPoint => {}
            SolverTermination::Cancelled => boundaries.push(TypestateBoundary {
                kind: TypestateBoundaryKind::Cancelled,
                message: "the typestate solver was cancelled".into(),
                omitted: 0,
            }),
            SolverTermination::ExceededBudget(exceeded) => boundaries.push(TypestateBoundary {
                kind: TypestateBoundaryKind::SolverWorkLimit,
                message: exceeded.to_string().into_boxed_str(),
                omitted: 0,
            }),
        }
        if let SemanticInputStatus::ExceededBudget { exceeded } =
            solved.result().result().coverage().semantic_status()
        {
            boundaries.push(TypestateBoundary {
                kind: TypestateBoundaryKind::SemanticWorkLimit,
                message: exceeded.to_string().into_boxed_str(),
                omitted: 0,
            });
        }
        let reached_rows = solved.result().result().reached().len() as u64;

        let finding_limits = TypestateFindingLimits::with_witness_limits(
            values.max_reached_rows as usize,
            values.max_findings as usize,
            WitnessReconstructionLimits::new(
                values.max_witness_steps as usize,
                values.max_witness_expansions as usize,
            )
            .expect("validated typestate witness limits are positive"),
            values.max_total_witness_expansions as usize,
            usize::try_from(values.max_witness_bytes).unwrap_or(usize::MAX),
        )
        .expect("validated typestate finding limits are within the engine bounds");
        let report = brokk_bifrost_flow_lib::engine::engine()
            .collect_summary_findings_with_limits(
                &protocol,
                &bindings,
                solved.result(),
                finding_limits,
                cancellation.token(),
            )
            .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?;

        if report.omitted() > 0 {
            boundaries.push(TypestateBoundary {
                kind: TypestateBoundaryKind::FindingLimit,
                message: "finding retention omitted at least one typestate finding".into(),
                omitted: report.omitted() as u64,
            });
        }
        if !report.analysis_complete() {
            boundaries.push(TypestateBoundary {
                kind: TypestateBoundaryKind::AnalysisIncomplete,
                message: "typestate analysis retained incomplete semantic evidence".into(),
                omitted: 0,
            });
        }

        let mut findings = Vec::with_capacity(report.findings().len());
        let mut omitted_witness_steps = 0_u64;
        for finding in report.findings() {
            let record = project_typestate_finding(&self.analyzer, &protocol, &bindings, finding)?;
            omitted_witness_steps = omitted_witness_steps.saturating_add(
                record
                    .witnesses
                    .iter()
                    .map(|witness| witness.omitted_steps_lower_bound)
                    .sum::<u64>(),
            );
            findings.push(record);
        }
        if omitted_witness_steps > 0 {
            boundaries.push(TypestateBoundary {
                kind: TypestateBoundaryKind::WitnessLimit,
                message: "witness reconstruction omitted at least one step".into(),
                omitted: omitted_witness_steps,
            });
        }

        let cancelled = boundaries
            .iter()
            .any(|boundary| boundary.kind == TypestateBoundaryKind::Cancelled);
        let budget_boundary = boundaries
            .iter()
            .find(|boundary| boundary.kind.is_budget())
            .map(|boundary| boundary.kind);
        let status = if cancelled {
            SemanticRelationStatus::Cancelled
        } else if budget_boundary.is_some() {
            SemanticRelationStatus::BudgetBounded
        } else if boundaries.is_empty() {
            SemanticRelationStatus::Complete
        } else {
            SemanticRelationStatus::FrontierBounded
        };
        // A frontier-bounded typestate answer is `Unproven`, not
        // `FrontierBounded`: the completion envelope's frontier kinds are the
        // relation vocabulary, and this surface's frontier reasons are protocol
        // reasons. Budget exhaustion stays actionable and names its dimension.
        let completion = if cancelled {
            ExtensionCompletion::Cancelled
        } else if let Some(kind) = budget_boundary {
            ExtensionCompletion::Truncated {
                limit: kind.limit_label().into(),
            }
        } else if boundaries.is_empty() {
            materialize_completion
        } else {
            ExtensionCompletion::Unproven
        };
        let snapshot = TypestateSnapshot::try_new(
            self.generation.clone(),
            request_digest,
            protocol_hash,
            status,
            findings,
            boundaries,
        )
        .map_err(|error| ExtensionError::Execution(error.to_string().into()))?;
        let work = ExtensionWork {
            result_items: snapshot.findings.len() as u64,
            result_bytes: encode_typestate_snapshot_json(&snapshot)
                .map(|bytes| bytes.len() as u64)
                .unwrap_or(0),
            semantic_nodes: reached_rows,
            semantic_edges: bindings.event_bindings().len() as u64,
            source_bytes,
            traversal_steps: 0,
        };
        Ok(with_tiers(
            make_outcome(
                Some(snapshot),
                completion,
                &self.generation,
                &echoed,
                operation,
                stability,
                work,
            ),
            &scope,
        ))
    }
}

/// The per-dimension solver budget one typestate request buys.
///
/// A uniform caller value clamped elementwise to the engine's own limits, so a
/// request can only ever narrow the bound. `a - (a - b)` under saturating
/// subtraction is the elementwise minimum, which keeps the clamp total without
/// a per-dimension setter the work vocabulary deliberately does not have.
fn clamp_solver_work(max_solver_steps: u64) -> SolverWork {
    let requested = SolverWork::uniform(usize::try_from(max_solver_steps).unwrap_or(usize::MAX));
    let engine = SolverWork::default_limits();
    engine.saturating_sub(engine.saturating_sub(requested))
}

/// Every call site one request span names, tightest match first.
///
/// One written call can lower to more than one semantic call site (a Java
/// `finally` body lowers once per completion route), so this returns a set
/// rather than a single site, and a caller's binding applies to all of them.
/// The ranking prefers the smallest call that encloses the span, then the
/// largest call the span itself encloses; nothing is matched by text.
fn call_sites_for_span(
    procedure: &ProcedureSemantics,
    start: u32,
    end: u32,
) -> Vec<&SemanticCallSite> {
    let bounds = |call: &SemanticCallSite| {
        let span = procedure
            .source_mapping(call.source)
            .expect("a validated call site has a source mapping")
            .locator
            .anchor()
            .span();
        (span.start_byte(), span.end_byte())
    };
    let mut enclosing = procedure
        .call_sites()
        .iter()
        .filter(|call| {
            let (call_start, call_end) = bounds(call);
            call_start <= start && end <= call_end
        })
        .collect::<Vec<_>>();
    if !enclosing.is_empty() {
        let tightest = enclosing
            .iter()
            .map(|call| {
                let (call_start, call_end) = bounds(call);
                call_end - call_start
            })
            .min()
            .expect("a nonempty candidate set has a minimum width");
        enclosing.retain(|call| {
            let (call_start, call_end) = bounds(call);
            call_end - call_start == tightest
        });
        return enclosing;
    }
    let mut enclosed = procedure
        .call_sites()
        .iter()
        .filter(|call| {
            let (call_start, call_end) = bounds(call);
            start <= call_start && call_end <= end
        })
        .collect::<Vec<_>>();
    if enclosed.is_empty() {
        return enclosed;
    }
    let widest = enclosed
        .iter()
        .map(|call| {
            let (call_start, call_end) = bounds(call);
            call_end - call_start
        })
        .max()
        .expect("a nonempty candidate set has a maximum width");
    enclosed.retain(|call| {
        let (call_start, call_end) = bounds(call);
        call_end - call_start == widest
    });
    enclosed
}

/// The value one port names at one call site.
fn port_value(call: &SemanticCallSite, port: TypestatePort) -> Option<ValueId> {
    match port {
        TypestatePort::Receiver => call.receiver,
        TypestatePort::Argument { ordinal } => call
            .arguments
            .get(ordinal as usize)
            .map(|argument| argument.value),
        TypestatePort::NormalResult { ordinal } => call.normal_result(ordinal as usize),
    }
}

const fn observation_role(role: TypestateRole) -> TypestateObjectRole {
    match role {
        TypestateRole::MatchedValue => TypestateObjectRole::MatchedValue,
        TypestateRole::AllocationResult => TypestateObjectRole::AllocationResult,
        TypestateRole::Receiver => TypestateObjectRole::Receiver,
        TypestateRole::Argument => TypestateObjectRole::Argument,
        TypestateRole::NormalReturn => TypestateObjectRole::NormalReturn,
        TypestateRole::ExceptionalReturn => TypestateObjectRole::ExceptionalReturn,
        TypestateRole::CurrentObject => TypestateObjectRole::CurrentObject,
    }
}

/// Lower the caller's span-addressed bindings into one engine binding plan.
///
/// Every decision here is the caller's: the tracked object is the value the
/// subject's own port names, each event observes exactly the sites its span
/// resolves to, and terminals observe the root's own exits. Nothing is
/// inferred, so this never introduces an observation the compiled protocol
/// does not declare.
fn lower_typestate_bindings(
    protocol: &CompiledProtocol,
    request: &TypestateRequest,
    procedure: &ProcedureSemantics,
    root: &ProcedureHandle,
) -> Result<TypestateBindingPlan, String> {
    let quality = TypestateBindingQuality::proven_unique();
    let context = TypestateBindingContext::root();
    let span_bounds = |span: &SourceSpan| -> Result<(u32, u32), String> {
        let start = u32::try_from(span.start_utf8_byte)
            .map_err(|_| "a source span byte offset exceeds u32".to_string())?;
        let end = u32::try_from(span.end_utf8_byte)
            .map_err(|_| "a source span byte offset exceeds u32".to_string())?;
        Ok((start, end))
    };

    let (start, end) = span_bounds(&request.subject.acquisition)?;
    let acquisitions = call_sites_for_span(procedure, start, end);
    let [acquisition] = acquisitions.as_slice() else {
        return Err(format!(
            "the typestate subject span names {} call sites; it must name exactly one",
            acquisitions.len()
        ));
    };
    let value = port_value(acquisition, request.subject.port).ok_or_else(|| {
        format!(
            "the typestate subject port {:?} names no value at its acquisition call",
            request.subject.port
        )
    })?;
    let object =
        AbstractObject::new(
            AccessPathRoot::Value(root.value_handle(value).ok_or_else(|| {
                "the subject value is not scoped to the analysis root".to_string()
            })?),
            ObjectCardinality::Singleton,
        )
        .map_err(|error| format!("the typestate subject is not a tracked object: {error}"))?;
    let class = TypestateSubjectClassKey::new(request.subject.class.as_ref())
        .map_err(|error| format!("invalid typestate subject class: {error}"))?;
    let subject_key = TypestateSubjectKey::for_object(class.clone(), &object);

    let point_site = |id| {
        TypestateObservationSite::program_point(
            root.point_handle(id)
                .expect("a materialized procedure owns its own program points"),
            context.clone(),
        )
    };
    let site_for = |site: &TypestateSite| -> Result<Vec<TypestateObservationSite>, String> {
        Ok(match site {
            TypestateSite::ProcedureEntry => vec![point_site(procedure.entry_point())],
            TypestateSite::NormalExit => vec![point_site(procedure.normal_exit_point())],
            TypestateSite::ExceptionalExit => vec![point_site(procedure.exceptional_exit_point())],
            TypestateSite::Call { span, .. } => {
                let (start, end) = span_bounds(span)?;
                let calls = call_sites_for_span(procedure, start, end);
                if calls.is_empty() {
                    return Err(format!(
                        "no call site in the analysis root covers bytes {}..{} of {}",
                        span.start_utf8_byte,
                        span.end_utf8_byte,
                        span.path.as_str()
                    ));
                }
                calls
                    .into_iter()
                    .map(|call| {
                        TypestateObservationSite::call_site(
                            root.call_site_handle(call.id)
                                .expect("a materialized procedure owns its own call sites"),
                            context.clone(),
                        )
                    })
                    .collect()
            }
        })
    };

    let seeds = vec![TypestateInitialSeedSpec::new(
        subject_key.clone(),
        ProtocolStateKey::new(request.subject.initial_state.as_ref())
            .map_err(|error| format!("invalid typestate initial state: {error}"))?,
        point_site(procedure.entry_point()),
        TypestateObjectRole::MatchedValue,
        quality.clone(),
    )];

    let mut events = Vec::new();
    for binding in &request.events {
        let key = ProtocolEventKey::new(binding.event.as_ref())
            .map_err(|error| format!("invalid typestate event key: {error}"))?;
        for site in site_for(&binding.site)? {
            events.push(TypestateEventBindingSpec::new(
                key.clone(),
                subject_key.clone(),
                site,
                binding.order,
                observation_role(binding.role),
                quality.clone(),
            ));
        }
    }

    let mut terminals = Vec::new();
    for binding in &request.terminals {
        let key = ProtocolExpectationKey::new(binding.expectation.as_ref())
            .map_err(|error| format!("invalid typestate expectation key: {error}"))?;
        let point = match binding.exit {
            TypestateExit::Normal => procedure.normal_exit_point(),
            TypestateExit::Exceptional => procedure.exceptional_exit_point(),
        };
        terminals.push(TypestateTerminalBindingSpec::new(
            key,
            subject_key.clone(),
            point_site(point),
            TypestateObjectRole::CurrentObject,
            quality.clone(),
        ));
    }

    TypestateBindingPlan::try_new(
        protocol,
        vec![BoundTypestateSubjectSpec::new(class, object, quality)],
        seeds,
        events,
        terminals,
    )
    .map_err(|error| format!("the typestate bindings do not form a plan: {error:?}"))
}

/// The workspace-relative, slash-normalized span one semantic locator denotes.
fn locator_span(
    analyzer: &WorkspaceAnalyzer,
    locator: &SemanticLocator,
) -> Result<SourceSpan, ExtensionError> {
    let root = analyzer.analyzer().project().root();
    let file = ProjectFile::new(root.to_path_buf(), locator.path().as_str());
    let rel_path = brokk_bifrost_analysis::path_utils::rel_path_string(&file);
    let span = locator.anchor().span();
    Ok(SourceSpan {
        path: NormalizedRelativePath::new(&rel_path)
            .map_err(|error| ExtensionError::Execution(error.to_string().into_boxed_str()))?,
        start_utf8_byte: span.start_byte() as u64,
        end_utf8_byte: span.end_byte() as u64,
    })
}

fn point_span(
    analyzer: &WorkspaceAnalyzer,
    handle: &ProgramPointHandle,
) -> Result<SourceSpan, ExtensionError> {
    let semantics = handle.procedure().semantics();
    let _point = semantics
        .point(handle.id())
        .expect("a validated witness point resolves in its own procedure");
    let locator = handle
        .locator()
        .expect("a validated witness point has a source mapping");
    locator_span(analyzer, locator)
}

/// Project one engine finding onto the wire, keeping every state, event, and
/// expectation as the caller's own key rather than a dense engine id.
fn project_typestate_finding(
    analyzer: &WorkspaceAnalyzer,
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    finding: &TypestateFinding,
) -> Result<TypestateFindingRecord, ExtensionError> {
    let subject = bindings
        .subject(finding.subject())
        .expect("a validated finding subject resolves in its binding plan");
    let state_key = |state| {
        protocol
            .state_key(state)
            .expect("a validated finding state resolves")
            .to_string()
            .into_boxed_str()
    };
    let kind = match finding.kind() {
        TypestateFindingKind::ErrorTransition {
            event, from, to, ..
        } => WireTypestateFindingKind::ErrorTransition {
            event: protocol
                .event(*event)
                .expect("a validated finding event resolves")
                .key()
                .to_string()
                .into_boxed_str(),
            from_state: state_key(*from),
            to_state: state_key(*to),
        },
        TypestateFindingKind::TerminalExpectation {
            expectation,
            actual_states,
            ..
        } => WireTypestateFindingKind::TerminalExpectation {
            expectation: protocol
                .terminal_expectation(*expectation)
                .expect("a validated finding expectation resolves")
                .key()
                .to_string()
                .into_boxed_str(),
            actual_states: actual_states
                .iter()
                .map(|state| state_key(*state))
                .collect(),
        },
    };
    let evidence = finding.evidence();
    let mut witnesses = Vec::with_capacity(finding.witnesses().len());
    for finding_witness in finding.witnesses() {
        let witness = finding_witness.witness();
        let mut steps = Vec::with_capacity(witness.step_count());
        for step in witness.steps() {
            steps.push(TypestateWitnessStep {
                kind: match step.kind() {
                    SummaryWitnessStepKind::Seed => TypestateWitnessStepKind::Seed,
                    SummaryWitnessStepKind::ModeledReceiver => TypestateWitnessStepKind::Edge {
                        edge_kind: "modeled_receiver".into(),
                    },
                    SummaryWitnessStepKind::Edge(kind) => TypestateWitnessStepKind::Edge {
                        edge_kind: kind.label().into(),
                    },
                    SummaryWitnessStepKind::EndSummaryGap(kind) => {
                        TypestateWitnessStepKind::EndSummaryGap {
                            return_kind: match kind {
                                ReturnTransferKind::Normal => TypestateReturnKind::Normal,
                                ReturnTransferKind::Exceptional => TypestateReturnKind::Exceptional,
                            },
                        }
                    }
                },
                source: point_span(analyzer, step.source())?,
                target: step
                    .target()
                    .map(|target| point_span(analyzer, target))
                    .transpose()?,
                proof: match step.proof() {
                    ProofStatus::Proven => SemanticProof::Proven,
                    ProofStatus::Unproven(reason) => SemanticProof::Unproven {
                        reason: reason.clone(),
                    },
                },
                completeness: match step.completeness() {
                    EvidenceCompleteness::Complete => SemanticRelationCompleteness::Complete,
                    EvidenceCompleteness::Partial(reason) => {
                        SemanticRelationCompleteness::Partial {
                            reason: reason.clone(),
                        }
                    }
                },
            });
        }
        witnesses.push(TypestateWitnessRecord {
            observed_state: finding_witness
                .observed_state()
                .and_then(|state| protocol.state_key(state))
                .map(|state| state.to_string().into_boxed_str()),
            steps: steps.into_boxed_slice(),
            truncated: witness.truncated(),
            omitted_steps_lower_bound: witness.omitted_steps_lower_bound() as u64,
        });
    }
    Ok(TypestateFindingRecord {
        subject: TypestateSubjectIdentity {
            class: subject.key().class().as_str().into(),
            identity: subject.key().public_canonical_rendering().into_boxed_str(),
        },
        site: locator_span(analyzer, finding.site())?,
        kind,
        certainty: match finding.certainty() {
            TypestateFindingCertainty::May => TypestateCertainty::May,
            TypestateFindingCertainty::Must => TypestateCertainty::Must,
            TypestateFindingCertainty::Inconclusive => TypestateCertainty::Inconclusive,
        },
        evidence: TypestateEvidence {
            path_proven: evidence.path_proven(),
            path_complete: evidence.path_complete(),
            analysis_complete: evidence.analysis_complete(),
            uncertainty: [
                (
                    TypestateUncertainty::AmbiguousDispatch,
                    TypestateUncertaintyKind::AmbiguousDispatch,
                ),
                (
                    TypestateUncertainty::UnknownCall,
                    TypestateUncertaintyKind::UnknownCall,
                ),
                (
                    TypestateUncertainty::ExternalCall,
                    TypestateUncertaintyKind::ExternalCall,
                ),
                (
                    TypestateUncertainty::Escape,
                    TypestateUncertaintyKind::Escape,
                ),
                (
                    TypestateUncertainty::IncompleteAnalysis,
                    TypestateUncertaintyKind::IncompleteAnalysis,
                ),
                (
                    TypestateUncertainty::UnmatchedEvent,
                    TypestateUncertaintyKind::UnmatchedEvent,
                ),
            ]
            .into_iter()
            .filter_map(|(internal, wire)| {
                evidence.uncertainty().contains(internal).then_some(wire)
            })
            .collect(),
            abstained: evidence.abstained(),
        },
        witnesses: witnesses.into_boxed_slice(),
        omitted_witnesses: finding.omitted_witnesses() as u64,
    })
}

/// The caller-supplied dimensions one derivation exhausted, in the order it hit
/// them, deduplicated. The first is the one the result's `limit` label names.
#[derive(Debug, Default)]
struct ExhaustedBudgets {
    dimensions: Vec<ExhaustedDimension>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExhaustedDimension {
    /// The request-limit field name, spelled as the caller spells it.
    limit: &'static str,
    kind: SemanticRelationBoundaryKind,
}

impl ExhaustedBudgets {
    fn record(&mut self, limit: &'static str, kind: SemanticRelationBoundaryKind) {
        debug_assert!(
            kind.is_budget(),
            "an exhausted budget must be reported with a budget boundary kind, got {kind:?}"
        );
        if !self
            .dimensions
            .iter()
            .any(|dimension| dimension.limit == limit)
        {
            self.dimensions.push(ExhaustedDimension { limit, kind });
        }
    }
}

/// The distinct boundary kinds present, sorted, for the frontier completion.
fn distinct_kinds(boundaries: &[SemanticRelationBoundary]) -> Box<[SemanticRelationBoundaryKind]> {
    let mut kinds = boundaries
        .iter()
        .map(|boundary| boundary.kind)
        .collect::<Vec<_>>();
    kinds.sort_unstable();
    kinds.dedup();
    kinds.into_boxed_slice()
}

/// Attaches the rung report (#2414 step 6) an operation's request scope
/// observed. Read at the end of the operation, so it covers every tier
/// crossing the answer paid for.
fn with_tiers<T>(
    mut outcome: ExtensionOutcome<T>,
    scope: &AnalyzerQueryScope<'_>,
) -> ExtensionOutcome<T> {
    outcome.metadata.tiers = ExtensionTierReport {
        syntax: scope.tier_access_count(InformationTier::Syntax) as u64,
        imports: scope.tier_access_count(InformationTier::Imports) as u64,
        supertypes: scope.tier_access_count(InformationTier::Supertypes) as u64,
        usage_graph: scope.tier_access_count(InformationTier::UsageGraph) as u64,
    };
    outcome
}

fn value_occurrence(
    endpoint: ValueFlowEndpoint,
    node: &SemanticNodeOccurrence,
    event_ordinal: u32,
    definition: bool,
) -> Result<ValueOccurrence, ExtensionError> {
    let projection = format!(
        "{:?}",
        ValueFlowCarrier::from(endpoint)
            .stable_key()
            .map_err(|error| ExtensionError::Execution(error.to_string().into()))?
    );
    let carrier = StableValueCarrier::new(&projection)
        .map_err(|error| ExtensionError::Execution(error.to_string().into()))?;
    Ok(ValueOccurrence {
        node: node.local_id,
        carrier,
        role: if definition {
            ValueOccurrenceRole::Definition
        } else {
            ValueOccurrenceRole::Use
        },
        phase: if definition {
            ValueObservationPhase::AfterEffects
        } else {
            ValueObservationPhase::BeforeEffects
        },
        event_ordinal,
    })
}

fn semantic_source_span(
    procedure: &ProcedureSemantics,
    path: &NormalizedRelativePath,
    mapping_id: SourceMappingId,
) -> SourceSpan {
    let mapping = procedure
        .source_mapping(mapping_id)
        .expect("validated semantic source mapping");
    let span = mapping.locator.anchor().span();
    SourceSpan {
        path: path.clone(),
        start_utf8_byte: span.start_byte() as u64,
        end_utf8_byte: span.end_byte() as u64,
    }
}

fn value_transfer_detail(
    transfer: brokk_bifrost_analysis::analyzer::semantic::ValueTransfer,
    procedure: &ProcedureSemantics,
    path: &NormalizedRelativePath,
    point_identity: &StableDigest,
) -> Result<ValueTransfer, ExtensionError> {
    let kind = match transfer.kind {
        TransferKind::Copy => ValueTransferKind::Copy,
        TransferKind::AggregateCopy => ValueTransferKind::AggregateCopy,
        TransferKind::Move { invalidation } => ValueTransferKind::Move {
            invalidation: match invalidation {
                MoveInvalidation::Invalidated => ValueMoveInvalidation::Invalidated,
                MoveInvalidation::Unknown => ValueMoveInvalidation::Unknown,
            },
        },
        TransferKind::Conversion { preservation } => ValueTransferKind::Conversion {
            preservation: match preservation {
                ValuePreservation::Identity => ValueConversionPreservation::Identity,
                ValuePreservation::Preserving => ValueConversionPreservation::Preserving,
                ValuePreservation::Changing => ValueConversionPreservation::Changing,
            },
        },
        TransferKind::Boxing => ValueTransferKind::Boxing,
        TransferKind::Unboxing => ValueTransferKind::Unboxing,
    };
    let operation = match transfer.operation {
        TransferOperation::None => ValueTransferOperation::None,
        TransferOperation::CallSite(call_site) => {
            let call_site = procedure
                .call_site(call_site)
                .expect("validated transfer operation call site");
            let span = semantic_source_span(procedure, path, call_site.source);
            let mut hasher = Sha256::new();
            update_framed(&mut hasher, b"value-transfer-call-site-v1");
            update_framed(&mut hasher, point_identity.as_str().as_bytes());
            update_framed(&mut hasher, span.path.as_str().as_bytes());
            update_framed(&mut hasher, &span.start_utf8_byte.to_be_bytes());
            update_framed(&mut hasher, &span.end_utf8_byte.to_be_bytes());
            ValueTransferOperation::CallSite {
                id: StableDigest::parse(
                    brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                        &hasher.finalize().into(),
                    ),
                )
                .expect("SHA-256 is canonical"),
                span,
            }
        }
        TransferOperation::CallArgumentConversion(conversion) => {
            ValueTransferOperation::CallArgumentConversion {
                id: StableDigest::parse(conversion.to_string()).expect("SHA-256 is canonical"),
            }
        }
        TransferOperation::ValueCarrierAdaptation(adaptation) => {
            ValueTransferOperation::ValueCarrierAdaptation {
                id: StableDigest::parse(adaptation.to_string()).expect("SHA-256 is canonical"),
            }
        }
        TransferOperation::Unknown => ValueTransferOperation::Unknown,
    };
    Ok(ValueTransfer { kind, operation })
}

const fn value_subtype(kind: ValueFlowRelationKind) -> ValueDependenceSubtype {
    match kind {
        ValueFlowRelationKind::Assignment => ValueDependenceSubtype::Assignment,
        ValueFlowRelationKind::OwnershipUnknown => ValueDependenceSubtype::OwnershipUnknown,
        ValueFlowRelationKind::Parameter => ValueDependenceSubtype::Parameter,
        ValueFlowRelationKind::Receiver => ValueDependenceSubtype::Receiver,
        ValueFlowRelationKind::NormalReturn => ValueDependenceSubtype::NormalReturn,
        ValueFlowRelationKind::ExceptionalReturn => ValueDependenceSubtype::ExceptionalReturn,
        ValueFlowRelationKind::Allocation => ValueDependenceSubtype::Allocation,
        ValueFlowRelationKind::MemoryLoad => ValueDependenceSubtype::FieldLoad,
        ValueFlowRelationKind::MemoryStore => ValueDependenceSubtype::FieldStore,
        ValueFlowRelationKind::Capture => ValueDependenceSubtype::Capture,
        // A handler binding is performed by the language runtime rather than
        // by any expression the program wrote, so it reports as the
        // language-defined transfer family. A container collapse (#2444
        // slice 2) is the same case for the same reason: reading a whole
        // object reads what is inside it, which no single expression in the
        // program spells. The #2103 subtype list is a wire vocabulary a
        // deployed extension host decodes exhaustively; adding a label to it
        // is its own compatibility decision and not part of either slice.
        ValueFlowRelationKind::HandlerBinding
        | ValueFlowRelationKind::ContainerCollapse
        | ValueFlowRelationKind::LanguageDefined => ValueDependenceSubtype::LanguageDefined,
    }
}

struct WorkspaceIdentities {
    generation: WorkspaceGeneration,
    content_identity: WorkspaceContentIdentity,
}

fn workspace_identities_for(
    project: &dyn Project,
    files: &std::collections::BTreeSet<ProjectFile>,
    config: &AnalyzerConfig,
    max_source_bytes: usize,
) -> Result<(WorkspaceIdentities, Vec<ExtensionDiagnostic>), ExtensionWorkspaceError> {
    let config_debug = format!("{config:?}");
    let mut generation_hasher = Sha256::new();
    generation_hasher.update(b"brokk-bifrost-extension-workspace-generation-v1\0");
    generation_hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    generation_hasher.update(EXTENSION_API_VERSION.major.to_le_bytes());
    generation_hasher.update(config_debug.as_bytes());

    let mut content_hasher = Sha256::new();
    content_hasher.update(b"brokk-bifrost-extension-workspace-content-v1\0");
    let api_major = EXTENSION_API_VERSION.major.to_le_bytes();
    update_framed(&mut content_hasher, &api_major);
    update_framed(&mut content_hasher, config_debug.as_bytes());

    generation_hasher.update(project.root().to_string_lossy().as_bytes());
    let mut open_diagnostics = Vec::new();
    for file in files.iter() {
        // Keep this stream byte-for-byte compatible with the pre-existing
        // local generation. The portable identity below deliberately uses
        // framed, slash-normalized paths instead.
        generation_hasher.update([0]);
        generation_hasher.update(file.rel_path().to_string_lossy().as_bytes());
        generation_hasher.update([0]);

        content_hasher.update([1]);
        let rel_path = brokk_bifrost_analysis::path_utils::rel_path_string(file);
        update_framed(&mut content_hasher, rel_path.as_bytes());
        match project.read_source_snapshot(file) {
            Ok(source) => {
                let source = source.source().as_bytes();
                if source.len() > max_source_bytes {
                    return Err(ExtensionWorkspaceError::Project(
                        format!(
                            "source exceeds extension open limit: {}",
                            file.rel_path().display()
                        )
                        .into_boxed_str(),
                    ));
                }
                generation_hasher.update(source);
                update_framed(&mut content_hasher, source);
            }
            // A file skipped at open time for binary content still exists in
            // the workspace. Its path plus a fixed marker participate in the
            // generation so adding, removing, or renaming such a file changes
            // the generation even though its content is never analyzed.
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                open_diagnostics.push(unsupported_content_diagnostic(file));
                let marker = b"<unsupported-file-content>";
                generation_hasher.update(marker);
                update_framed(&mut content_hasher, marker);
            }
            Err(error) => {
                return Err(ExtensionWorkspaceError::Project(
                    error.to_string().into_boxed_str(),
                ));
            }
        }
    }
    Ok((
        WorkspaceIdentities {
            generation: WorkspaceGeneration::new(
                StableDigest::parse(
                    brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                        &generation_hasher.finalize().into(),
                    ),
                )
                .expect("SHA-256 is canonical"),
            ),
            content_identity: WorkspaceContentIdentity::new(
                StableDigest::parse(
                    brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                        &content_hasher.finalize().into(),
                    ),
                )
                .expect("SHA-256 is canonical"),
            ),
        },
        open_diagnostics,
    ))
}

fn update_framed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}
/// Diagnostic for a workspace file skipped at open time because the source
/// reader could not ingest its content. The span is
/// omitted only when the file's own path cannot be expressed as a normalized
/// relative path; the message always names the file.
fn unsupported_content_diagnostic(file: &ProjectFile) -> ExtensionDiagnostic {
    // Separator-normalized on every platform: `NormalizedRelativePath` rejects
    // backslashes outright, so a raw Windows `rel_path` would lose the span,
    // and the message must name the same slash-form path clients see in spans.
    let rel_path = brokk_bifrost_analysis::path_utils::rel_path_string(file);
    ExtensionDiagnostic {
        code: "workspace.unsupported_file_content".into(),
        message: format!("skipped non-UTF-8 file: {rel_path}").into_boxed_str(),
        source: NormalizedRelativePath::new(&rel_path)
            .ok()
            .map(|path| SourceSpan {
                path,
                start_utf8_byte: 0,
                end_utf8_byte: 0,
            }),
    }
}
fn capability(value: &str) -> ExtensionCapabilityId {
    ExtensionCapabilityId::new(value).expect("static capability is valid")
}
/// The identity anchor of one extension semantic node (#2411).
///
/// Deliberately mirrors `PolicyFindingId::from_match_anchor()`: nothing here is
/// a coordinate or a workspace-wide value, so an edit that does not touch the
/// denoted bytes, the enclosing declaration, or the ordering of identical
/// siblings leaves the id unchanged. Editing the denoted bytes *does* change
/// the id, so an old id can never silently alias a changed node.
struct SemanticNodeAnchor<'a> {
    /// Workspace-relative, slash-normalized path. Never the absolute path and
    /// never the project root, so relocating the checkout is not observable.
    path: &'a str,
    /// The enclosing declaration path, rendered from the node's
    /// `SemanticLocator` declaration segments (kind, name, sibling ordinal).
    /// Segment anchors are excluded: they are byte offsets.
    owner: &'a str,
    /// The exact source bytes the node denotes -- not its offsets.
    slice: &'a str,
    /// Position among otherwise identical anchors (same path, owner and slice)
    /// in document order within the procedure, so byte-identical siblings stay
    /// distinct and an identical earlier insertion shifts only its own
    /// duplicates.
    occurrence_ordinal: u32,
}

fn stable_semantic_id(anchor: &SemanticNodeAnchor<'_>) -> StableDigest {
    let mut hasher = Sha256::new();
    let mut field = |value: &[u8]| {
        let length = u64::try_from(value.len()).expect("usize fits in u64 on supported targets");
        hasher.update(length.to_be_bytes());
        hasher.update(value);
    };
    field(b"semantic-node-v2");
    field(anchor.path.as_bytes());
    field(anchor.owner.as_bytes());
    field(
        brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &Sha256::digest(anchor.slice.as_bytes()).into(),
        )
        .as_bytes(),
    );
    field(&anchor.occurrence_ordinal.to_be_bytes());
    StableDigest::parse(
        brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &hasher.finalize().into(),
        ),
    )
    .expect("SHA-256 is canonical")
}

/// The derived anchor parts of one program point, in `points()` order.
struct DerivedNodeAnchor {
    owner: String,
    slice: String,
    occurrence_ordinal: u32,
}

/// Derives the identity anchor of every program point of one procedure.
///
/// Ordinals are assigned in document order over the whole procedure, so a node
/// keeps its ordinal regardless of the request's node budget and regardless of
/// the order `points()` happens to store points in.
fn semantic_node_anchors(procedure: &ProcedureSemantics, source: &str) -> Vec<DerivedNodeAnchor> {
    let mut spans = Vec::with_capacity(procedure.points().len());
    let mut parts = procedure
        .points()
        .iter()
        .map(|point| {
            let mapping = procedure
                .source_mapping(point.source)
                .expect("validated semantic source mapping");
            let span = mapping.locator.anchor().span();
            spans.push((span.start_byte(), span.end_byte()));
            let (start, end) = (span.start_byte() as usize, span.end_byte() as usize);
            DerivedNodeAnchor {
                owner: semantic_owner_key(&mapping.locator),
                // A mapped span that is not a char boundary of the current
                // source cannot happen for a materialization of this same
                // revision; an empty slice keeps identity total rather than
                // panicking a caller's request if it ever does.
                slice: source.get(start..end).unwrap_or_default().to_owned(),
                occurrence_ordinal: 0,
            }
        })
        .collect::<Vec<_>>();
    let mut document_order = (0..parts.len()).collect::<Vec<_>>();
    document_order.sort_by_key(|&index| (spans[index], index));
    // Keyed by the digest of the identical-anchor key (owner plus slice) so a
    // procedure with large denoted slices does not carry them twice.
    let mut seen: HashMap<[u8; 32], u32> = HashMap::new();
    for index in document_order {
        let mut hasher = Sha256::new();
        hasher.update((parts[index].owner.len() as u64).to_be_bytes());
        hasher.update(parts[index].owner.as_bytes());
        hasher.update(parts[index].slice.as_bytes());
        let key: [u8; 32] = hasher.finalize().into();
        let ordinal = seen.entry(key).or_insert(0);
        parts[index].occurrence_ordinal = *ordinal;
        *ordinal += 1;
    }
    parts
}

/// Renders one node's enclosing declaration path into the stable owner string
/// the anchor hashes. Only stable parts participate: the segment kind label,
/// the declared name (absent for an anonymous callable), and the sibling
/// ordinal that distinguishes same-shaped siblings. The segment's own
/// `SourceAnchor` is a byte offset and is excluded on purpose.
fn semantic_owner_key(locator: &SemanticLocator) -> String {
    let mut owner = String::new();
    for segment in locator.declaration().segments() {
        if !owner.is_empty() {
            owner.push('/');
        }
        owner.push_str(segment.kind().stable_label());
        owner.push(':');
        owner.push_str(segment.name().unwrap_or("<anonymous>"));
        owner.push('#');
        owner.push_str(&segment.sibling_ordinal().to_string());
    }
    owner
}

/// The caller's `max_source_bytes` bounds the file a request materializes. The
/// semantic service lowers every artifact under its producer budget and serves
/// stored, cached and freshly lowered artifacts alike, so a request source
/// limit does not refuse inside it. The request refuses here instead, by the
/// file's own size, which every origin of its artifact shares (#3008).
fn refuse_source_over_budget(
    budget: &SemanticBudget,
    source: &str,
) -> Option<(ExtensionCompletion, ExtensionWork)> {
    let work = SemanticWork {
        source_bytes: source.len(),
        ..SemanticWork::default()
    };
    let exceeded = budget.check_admission(work).err()?;
    Some((
        exceeded_budget_completion(&exceeded),
        ExtensionWork {
            source_bytes: source.len() as u64,
            ..Default::default()
        },
    ))
}

fn exceeded_budget_completion(exceeded: &SemanticBudgetExceeded) -> ExtensionCompletion {
    ExtensionCompletion::ExceededBudget {
        dimension: exceeded.dimension().public_lane().label().into(),
    }
}

fn semantic_completion<T>(outcome: &SemanticOutcome<T>) -> ExtensionCompletion {
    match outcome {
        SemanticOutcome::Complete { .. } => ExtensionCompletion::Complete,
        SemanticOutcome::Ambiguous { .. } => ExtensionCompletion::Ambiguous,
        SemanticOutcome::Unknown { .. } => ExtensionCompletion::Unknown,
        SemanticOutcome::Unsupported { capability, .. } => ExtensionCompletion::Unsupported {
            capability: ExtensionCapabilityId::new(format!("semantic.{}", capability.label()))
                .unwrap(),
        },
        SemanticOutcome::Unproven { .. } => ExtensionCompletion::Unproven,
        SemanticOutcome::ExceededBudget { exceeded, .. } => exceeded_budget_completion(exceeded),
        SemanticOutcome::Cancelled { .. } => ExtensionCompletion::Cancelled,
    }
}
fn make_outcome<T>(
    value: Option<T>,
    completion: ExtensionCompletion,
    generation: &WorkspaceGeneration,
    limits: &ExtensionLimits,
    operation: &str,
    stability: ApiStability,
    work: ExtensionWork,
) -> ExtensionOutcome<T> {
    ExtensionOutcome {
        completion,
        value,
        metadata: ExtensionResultMetadata {
            api: EXTENSION_API_VERSION,
            operation: capability(operation),
            stability,
            generation: generation.clone(),
            diagnostics: Box::new([]),
            work,
            // Zero reads as "no tier crossing observed"; an operation that ran
            // under a request scope overwrites it through `with_tiers`.
            tiers: ExtensionTierReport::default(),
            limits: limits.values(),
            provenance: vec![
                format!("brokk-bifrost-runtime:{}", env!("CARGO_PKG_VERSION")).into_boxed_str(),
            ]
            .into_boxed_slice(),
        },
    }
}

#[derive(Debug, Clone)]
pub struct StructuralRequest {
    pub compatibility: ExtensionCompatibility,
    pub expected_generation: WorkspaceGeneration,
    pub query: CodeQuery,
    pub limits: ExtensionLimits,
}
impl Serialize for StructuralRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        (
            &self.compatibility,
            &self.expected_generation,
            self.query.to_canonical_json(),
            &self.limits,
        )
            .serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for StructuralRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let (compatibility, expected_generation, query, limits): (
            ExtensionCompatibility,
            WorkspaceGeneration,
            Value,
            ExtensionLimits,
        ) = Deserialize::deserialize(deserializer)?;
        let query = CodeQuery::from_json(&query).map_err(serde::de::Error::custom)?;
        Ok(Self {
            compatibility,
            expected_generation,
            query,
            limits,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructuralResult {
    pub items: Box<[Value]>,
}

// Persistence tests live here rather than in `tests/extension/` because the
// reuse evidence (extraction/hydration counters) sits on the deliberately
// private `analyzer` field.
#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::structural::StructuralFactProvider;
    use brokk_bifrost_analysis::gitblob::{CACHE_DIR_ENV, CACHE_ROOT_ENV};
    use brokk_bifrost_analysis::revision_input::tree_builder::SavedDiskCaptureCache;
    use brokk_bifrost_test_macros::hardwon;
    use std::path::Path;

    const SOURCE: &str = "export function answer() { return 42; }\n";

    const CACHE_LOCATION_OVERRIDES: [&str; 3] = [
        CACHE_ROOT_ENV,
        CACHE_DIR_ENV,
        "BIFROST_SEMANTIC_PACK_CACHE_ROOT",
    ];

    const PRIVATE_CACHE_ROOT_CHILD_ENV: &str =
        "BIFROST_TEST_PERSISTED_OPEN_PRIVATE_CACHE_ROOT_CHILD";

    /// Run `test` again in a child process without cache-location overrides so
    /// tests of default `<project_root>/.bifrost/cache` placement stay hermetic
    /// when a gate sets `BIFROST_CACHE_ROOT` (#15229, same pattern as #14965).
    fn run_without_cache_overrides(test: &str) -> bool {
        if CACHE_LOCATION_OVERRIDES
            .iter()
            .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()))
        {
            return false;
        }
        let platform_cache = tempfile::tempdir().expect("private platform cache for the child");
        rerun_in_child(test, |command| {
            for name in CACHE_LOCATION_OVERRIDES {
                command.env_remove(name);
            }
            command
                .env("XDG_CACHE_HOME", platform_cache.path())
                .env("LOCALAPPDATA", platform_cache.path());
            #[cfg(target_os = "macos")]
            command.env("HOME", platform_cache.path());
        });
        true
    }

    /// Run one test of this binary in a child process with an adjusted
    /// environment, requiring the child to run and pass exactly that test.
    fn rerun_in_child(test: &str, configure: impl FnOnce(&mut std::process::Command)) {
        let mut command = std::process::Command::new(std::env::current_exe().expect("test binary"));
        command.args(["--exact", test, "--nocapture"]);
        configure(&mut command);
        let output = command.output().expect("run the test in a child process");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "{test}: the child must run and pass exactly one test; stdout:\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn write_project(root: &Path) {
        std::fs::write(root.join("app.ts"), SOURCE).unwrap();
    }

    fn open(root: &Path, persisted: bool) -> ExtensionWorkspace {
        let options = ExtensionWorkspaceOptions::new(root);
        let options = if persisted {
            options.persisted()
        } else {
            options
        };
        ExtensionWorkspace::open(
            options,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap()
    }

    fn provider(workspace: &ExtensionWorkspace) -> &dyn StructuralFactProvider {
        workspace.analyzer.analyzer().structural_fact_providers()[0]
    }

    fn commit_all(repo: &git2::Repository) {
        let signature = git2::Signature::now("bifrost-test", "test@example.invalid").unwrap();
        crate::test_git_support::commit_all_without_parent(repo, "init", &signature);
    }

    #[test]
    fn content_identity_is_portable_and_tracks_source_and_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let first_root = temp.path().join("first");
        let second_root = temp.path().join("second");
        std::fs::create_dir_all(&first_root).unwrap();
        std::fs::create_dir_all(&second_root).unwrap();
        write_project(&first_root);
        write_project(&second_root);

        let first_root = first_root.canonicalize().unwrap();
        let second_root = second_root.canonicalize().unwrap();
        let first = open(&first_root, false);
        let second = open(&second_root, false);
        assert_ne!(first.generation(), second.generation());
        assert_eq!(first.content_identity(), second.content_identity());
        let description = first.describe();
        assert_eq!(&description.content_identity, first.content_identity());

        std::fs::write(
            first_root.join("app.ts"),
            "export function answer() { return 43; }\n",
        )
        .unwrap();
        let source_changed = open(&first_root, false);
        assert_ne!(first.content_identity(), source_changed.content_identity());

        let mut options = ExtensionWorkspaceOptions::new(&second_root);
        options.analyzer_config.dispatch_hierarchy_expansion =
            brokk_bifrost_analysis::analyzer::DispatchHierarchyExpansion::CONCRETE_OVERRIDES;
        let configuration_changed = ExtensionWorkspace::open(
            options,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert_ne!(
            second.content_identity(),
            configuration_changed.content_identity()
        );
    }

    #[test]
    #[hardwon(
        "#15229: default cache placement test inherited BIFROST_CACHE_ROOT from gate environment"
    )]
    fn persisted_open_populates_a_cache_the_reopen_hydrates_from() {
        if run_without_cache_overrides(
            "extension::workspace::tests::persisted_open_populates_a_cache_the_reopen_hydrates_from",
        ) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_project(&root);
        let file = ProjectFile::new(root.clone(), "app.ts");

        let first = open(&root, true);
        let project_root = first.project().root().to_path_buf();
        let store = first.store().clone();
        assert_eq!(store.requested, ExtensionPersistenceMode::Persisted);
        assert_eq!(store.engaged, ExtensionPersistenceMode::Persisted);
        assert!(store.diagnostics.is_empty());
        let cache_db =
            Path::new(store.cache_db.as_deref().expect("engaged store has a path")).to_path_buf();
        assert!(cache_db.starts_with(project_root.join(".bifrost/cache")));
        assert!(cache_db.exists(), "the reported store must exist on disk");
        let facts = provider(&first).structural_facts(&file).unwrap();
        assert_eq!(facts.source(), SOURCE);
        let generation = first.generation().clone();
        drop(first);

        // Reuse evidence is counter-based, not timing-based: the reopened
        // provider must answer from a hydrated snapshot without a single
        // parse-and-normalize extraction. Wall-clock ceilings on the two opens
        // measured the host (#14777). Open no longer rewrites a populated store
        // (no VACUUM to the preferred page size); `cache_db`'s
        // `populated_wal_store_keeps_legacy_page_size_without_losing_rows_or_metadata`
        // pins that with an active reader.
        let second = open(&root, true);
        assert_eq!(second.generation(), &generation);
        assert_eq!(second.store(), &store);
        let provider = provider(&second);
        let hydrated_before = provider.structural_hydration_count();
        let facts = provider.structural_facts(&file).unwrap();
        assert_eq!(facts.source(), SOURCE);
        assert_eq!(
            provider.structural_extraction_count(),
            0,
            "a persisted reopen must reuse the populated cache, not re-extract"
        );
        assert_eq!(provider.structural_hydration_count(), hydrated_before + 1);
    }

    #[test]
    #[hardwon(
        "#15229: persisted open and reopen must share a relocated private BIFROST_CACHE_ROOT"
    )]
    fn persisted_open_reopen_hydrates_under_private_cache_root() {
        let test_name =
            "extension::workspace::tests::persisted_open_reopen_hydrates_under_private_cache_root";
        if std::env::var_os(PRIVATE_CACHE_ROOT_CHILD_ENV).is_none() {
            let private_cache_root = tempfile::tempdir().unwrap();
            let private_xdg = tempfile::tempdir().unwrap();
            rerun_in_child(test_name, |command| {
                for name in CACHE_LOCATION_OVERRIDES {
                    command.env_remove(name);
                }
                command
                    .env(PRIVATE_CACHE_ROOT_CHILD_ENV, "1")
                    .env(CACHE_ROOT_ENV, private_cache_root.path())
                    .env("XDG_CACHE_HOME", private_xdg.path())
                    .env("LOCALAPPDATA", private_xdg.path());
                #[cfg(target_os = "macos")]
                command.env("HOME", private_xdg.path());
            });
            return;
        }

        let expected_cache_root = PathBuf::from(
            std::env::var_os(CACHE_ROOT_ENV)
                .expect("child process receives private BIFROST_CACHE_ROOT"),
        );
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        write_project(&root);
        let file = ProjectFile::new(root.clone(), "app.ts");

        let first = open(&root, true);
        let project_root = first.project().root().to_path_buf();
        let store = first.store().clone();
        assert_eq!(store.requested, ExtensionPersistenceMode::Persisted);
        assert_eq!(store.engaged, ExtensionPersistenceMode::Persisted);
        assert!(store.diagnostics.is_empty());
        let cache_db =
            Path::new(store.cache_db.as_deref().expect("engaged store has a path")).to_path_buf();
        assert!(
            cache_db.starts_with(&expected_cache_root),
            "expected cache under private BIFROST_CACHE_ROOT {}, got {}",
            expected_cache_root.display(),
            cache_db.display()
        );
        assert!(
            !project_root.join(".bifrost").exists(),
            "relocated persisted open must not create a workspace-local .bifrost directory"
        );
        assert!(cache_db.exists(), "the reported store must exist on disk");
        let facts = provider(&first).structural_facts(&file).unwrap();
        assert_eq!(facts.source(), SOURCE);
        let generation = first.generation().clone();
        drop(first);

        let second = open(&root, true);
        assert_eq!(second.generation(), &generation);
        assert_eq!(second.store(), &store);
        let provider = provider(&second);
        let hydrated_before = provider.structural_hydration_count();
        let facts = provider.structural_facts(&file).unwrap();
        assert_eq!(facts.source(), SOURCE);
        assert_eq!(
            provider.structural_extraction_count(),
            0,
            "a persisted reopen under BIFROST_CACHE_ROOT must reuse the relocated cache"
        );
        assert_eq!(provider.structural_hydration_count(), hydrated_before + 1);
    }

    #[test]
    #[hardwon(
        "#15229: default cache placement test must stay hermetic when BIFROST_CACHE_ROOT is set"
    )]
    fn default_cache_placement_test_is_hermetic_under_private_cache_root() {
        let private_cache_root = tempfile::tempdir().unwrap();
        let private_xdg = tempfile::tempdir().unwrap();
        rerun_in_child(
            "extension::workspace::tests::persisted_open_populates_a_cache_the_reopen_hydrates_from",
            |command| {
                for name in CACHE_LOCATION_OVERRIDES {
                    command.env_remove(name);
                }
                command
                    .env(CACHE_ROOT_ENV, private_cache_root.path())
                    .env("XDG_CACHE_HOME", private_xdg.path())
                    .env("LOCALAPPDATA", private_xdg.path());
                #[cfg(target_os = "macos")]
                command.env("HOME", private_xdg.path());
            },
        );
        assert!(
            std::fs::read_dir(private_cache_root.path())
                .unwrap()
                .next()
                .is_none(),
            "default cache placement test must not write into the inherited BIFROST_CACHE_ROOT"
        );
    }

    #[test]
    fn linked_worktree_engages_the_primary_checkouts_shared_cache() {
        let temp = tempfile::tempdir().unwrap();
        let primary_root = temp.path().join("primary");
        std::fs::create_dir(&primary_root).unwrap();
        let repo = git2::Repository::init(&primary_root).unwrap();
        write_project(&primary_root);
        commit_all(&repo);
        let linked_root = temp.path().join("linked");
        repo.worktree("linked", &linked_root, None).unwrap();

        let primary = open(&primary_root.canonicalize().unwrap(), true);
        let linked = open(&linked_root.canonicalize().unwrap(), true);
        assert_eq!(linked.store().engaged, ExtensionPersistenceMode::Persisted);
        assert_eq!(
            linked.store().cache_db,
            primary.store().cache_db,
            "a linked worktree must engage the primary checkout's shared cache"
        );
        assert!(
            !linked_root.join(".bifrost").exists(),
            "a linked worktree must not fork a private cache"
        );
    }

    #[test]
    fn warm_extension_capture_reads_only_edited_file() {
        fn wait_for_next_timestamp_second(path: &Path) {
            let modified = std::fs::metadata(path).unwrap().modified().unwrap();
            if let Ok(delay) = (modified + std::time::Duration::from_secs(1))
                .duration_since(std::time::SystemTime::now())
            {
                std::thread::sleep(delay);
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = git2::Repository::init(root).unwrap();
        // A host's global core.autocrlf would change the bytes Git records,
        // which the size check rightly hashes; pin LF so the counts are exact.
        repo.config()
            .unwrap()
            .set_bool("core.autocrlf", false)
            .unwrap();
        for i in 0..16 {
            std::fs::write(
                root.join(format!("file{i}.ts")),
                format!("// file {i}: {}\n", "x".repeat(1024)),
            )
            .unwrap();
        }
        commit_all(&repo);
        // A repository at rest: the index written well after its entries.
        // Entries recorded within one timestamp tick of the index write are
        // racy and rightly hashed; a sleep before the write left that margin
        // to the host's clocks.
        let index_path = repo.path().join("index");
        std::fs::File::options()
            .write(true)
            .open(&index_path)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(
                    std::time::SystemTime::now() + std::time::Duration::from_secs(10),
                ),
            )
            .unwrap();
        let first = open(root, false);
        std::fs::write(root.join("file0.ts"), b"edited\n").unwrap();
        let frozen = first.analyzer.analyzer().project();
        let original = frozen.file_by_rel_path(Path::new("file0.ts")).unwrap();
        assert!(
            frozen
                .read_source(&original)
                .unwrap()
                .starts_with("// file 0:")
        );
        let objects =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        // The reusable cache only trusts a prior stat when its mtime is in a
        // whole second before the preceding capture began.
        wait_for_next_timestamp_second(&root.join("file0.ts"));
        let mut capture_cache = SavedDiskCaptureCache::default();
        let capture = capture_cache.capture(root, &objects, u64::MAX).unwrap();
        let stateless = SavedDiskCapture::capture(root, &objects, u64::MAX).unwrap();
        assert_eq!(capture.tree_oid, stateless.tree_oid);
        assert_eq!(capture.omissions, stateless.omissions);
        let filesystem = brokk_bifrost_analysis::analyzer::FilesystemProject::new(root).unwrap();
        let files = filesystem.all_files_shared().unwrap();
        let baseline_bytes: u64 = files
            .iter()
            .map(|file| std::fs::metadata(file.abs_path()).unwrap().len())
            .sum();

        std::fs::write(root.join("file1.ts"), b"a second dirty edit\n").unwrap();
        wait_for_next_timestamp_second(&root.join("file1.ts"));
        let second_cached = capture_cache.capture(root, &objects, u64::MAX).unwrap();
        let second_stateless = SavedDiskCapture::capture(root, &objects, u64::MAX).unwrap();
        assert_eq!(second_cached.tree_oid, second_stateless.tree_oid);
        assert_eq!(second_cached.omissions, second_stateless.omissions);

        std::fs::write(root.join("file0.ts"), b"file zero changed again\n").unwrap();
        wait_for_next_timestamp_second(&root.join("file0.ts"));
        let third_cached = capture_cache.capture(root, &objects, u64::MAX).unwrap();
        let third_stateless = SavedDiskCapture::capture(root, &objects, u64::MAX).unwrap();
        assert_eq!(third_cached.tree_oid, third_stateless.tree_oid);
        assert_eq!(third_cached.omissions, third_stateless.omissions);
        let trusted = brokk_bifrost_analysis::content_digest::on_trusted_local_file_system(root);
        if cfg!(unix) && trusted {
            assert!(
                second_cached.stats.files_opened < second_stateless.stats.files_opened,
                "cache should reuse the first still-dirty file: cached={:?} stateless={:?}",
                second_cached.stats,
                second_stateless.stats
            );
            assert!(
                third_cached.stats.files_opened < third_stateless.stats.files_opened,
                "cache should reuse the second still-dirty file: cached={:?} stateless={:?}",
                third_cached.stats,
                third_stateless.stats
            );
        }

        // Open's diagnostic loop reads every listed blob once. Count those
        // reads and their bytes from the captured tree's ODB headers; the
        // fixture's UTF-8 text needs no decoding expansion.
        let diagnostic_bytes: usize = objects
            .with_repository(|repo| {
                let tree = repo.find_tree(capture.tree_oid.into()).unwrap();
                let odb = repo.odb().unwrap();
                files
                    .iter()
                    .map(|file| {
                        let entry = tree.get_path(file.rel_path()).unwrap();
                        odb.read_header(entry.id()).unwrap().0
                    })
                    .sum()
            })
            .unwrap();
        eprintln!(
            "warm edit capture: files_opened={} bytes_hashed={}; repeated cached captures: second_files_opened={} third_files_opened={}; master OverlayProject full-read baseline: files_opened={} bytes_read={baseline_bytes} bytes_hashed={baseline_bytes}; diagnostic ODB: blob_reads={} bytes_read={diagnostic_bytes}",
            capture.stats.files_opened,
            capture.stats.bytes_hashed,
            second_cached.stats.files_opened,
            third_cached.stats.files_opened,
            files.len(),
            files.len(),
        );
        assert!(capture.stats.files_opened >= 1, "{:?}", capture.stats);
        // The exact count needs what the clean-index shortcut requires:
        // sub-second change times and a trusted local file system. Elsewhere,
        // Windows included, every file is read and hashed.
        let entry = repo
            .index()
            .unwrap()
            .get_path(Path::new("file1.ts"), 0)
            .unwrap();
        let context = format!(
            "stats={:?} index_written={:?} file1.mtime={:?} file1.ctime={:?} trusted={trusted}",
            capture.stats,
            std::fs::metadata(&index_path).and_then(|metadata| metadata.modified()),
            entry.mtime,
            entry.ctime,
        );
        if cfg!(unix) && entry.ctime.nanoseconds() != 0 && trusted {
            assert_eq!(capture.stats.files_opened, 1, "{context}");
            assert_eq!(capture.stats.bytes_hashed, 7, "{context}");
        } else {
            assert_eq!(capture.stats.files_opened, 16, "{context}");
            assert_eq!(capture.stats.bytes_hashed, baseline_bytes, "{context}");
        }
        assert_eq!(files.len(), 16);
        assert_eq!(diagnostic_bytes as u64, baseline_bytes);
        let second = open(root, false);
        assert_ne!(first.content_identity(), second.content_identity());
    }

    #[test]
    #[hardwon("29923620e0a2: capture omitted Git-ignored analysis rules")]
    fn extension_open_honors_git_ignored_bifrostignore() {
        use brokk_bifrost_analysis::analyzer::Language;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = git2::Repository::init(root).unwrap();
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/hidden.ts"), SOURCE).unwrap();
        std::fs::write(root.join("nested/visible.ts"), SOURCE).unwrap();
        std::fs::write(root.join("nested/.bifrostignore"), "hidden.ts\n").unwrap();
        std::fs::write(repo.path().join("info/exclude"), ".bifrostignore\n").unwrap();
        commit_all(&repo);
        assert!(
            repo.status_should_ignore(Path::new("nested/.bifrostignore"))
                .unwrap()
        );
        assert!(
            repo.index()
                .unwrap()
                .get_path(Path::new("nested/.bifrostignore"), 0)
                .is_none()
        );
        let objects =
            RevisionObjectDatabase::new_ephemeral(&[repo.commondir().join("objects")]).unwrap();
        let capture = SavedDiskCapture::capture(root, &objects, u64::MAX).unwrap();
        assert!(capture.stats.files_opened >= 1);
        assert!(capture.stats.bytes_hashed >= "hidden.ts\n".len() as u64);
        let workspace = open(root, false);
        let project = workspace.analyzer.analyzer().project();
        assert!(
            project
                .file_by_rel_path(Path::new("nested/.bifrostignore"))
                .is_some()
        );
        let analyzable = project.analyzable_files(Language::TypeScript).unwrap();
        assert!(
            analyzable
                .iter()
                .any(|file| file.rel_path() == Path::new("nested/visible.ts"))
        );
        assert!(
            !analyzable
                .iter()
                .any(|file| file.rel_path() == Path::new("nested/hidden.ts"))
        );
        let declarations: Vec<_> = workspace.analyzer.analyzer().all_declarations().collect();
        assert!(
            declarations
                .iter()
                .any(|unit| unit.source().rel_path() == Path::new("nested/visible.ts"))
        );
        assert!(
            !declarations
                .iter()
                .any(|unit| unit.source().rel_path() == Path::new("nested/hidden.ts"))
        );
    }

    #[test]
    #[hardwon("#16449: an oversized text file was hashed and stored before the open refused it")]
    fn open_reports_unsupported_content_and_preserves_size_limit() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("good.rs"), "fn good() {}\n").unwrap();
        std::fs::write(temp.path().join("bad.bin"), [0xff, 0, 0xfe]).unwrap();
        std::fs::write(temp.path().join("bad.rs"), [0xff, 0, 0xfe]).unwrap();
        let workspace = open(temp.path(), false);
        let diagnostics = workspace.describe().open_diagnostics;
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("bad.bin"))
        );

        let limited = tempfile::tempdir().unwrap();
        std::fs::write(limited.path().join("large.txt"), "abc").unwrap();
        let mut options = ExtensionWorkspaceOptions::new(limited.path());
        let mut values = options.limits.values();
        values.source_bytes = 2;
        options.limits = ExtensionLimits::new(values).unwrap();
        let error = match ExtensionWorkspace::open(
            options,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        ) {
            Err(ExtensionWorkspaceError::Project(message)) => message,
            _ => panic!("expected source-size project error"),
        };
        assert_eq!(&*error, "source exceeds extension open limit: large.txt");

        // An oversized dirty binary is exempt from the early refusal: it has
        // always opened with the unsupported-content diagnostic instead.
        let binary = tempfile::tempdir().unwrap();
        std::fs::write(binary.path().join("big.bin"), [0xff, 0, 0xfe, 0xfd]).unwrap();
        let mut options = ExtensionWorkspaceOptions::new(binary.path());
        let mut values = options.limits.values();
        values.source_bytes = 2;
        options.limits = ExtensionLimits::new(values).unwrap();
        let workspace = ExtensionWorkspace::open(
            options,
            &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
        )
        .unwrap();
        assert!(
            workspace
                .describe()
                .open_diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("big.bin"))
        );

        // At capture level the oversized text is refused before it is read,
        // hashed or written: its blob never reaches the private store.
        let objects = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let error = match SavedDiskCapture::capture(limited.path(), &objects, 2) {
            Ok(_) => panic!("oversized text capture must fail"),
            Err(error) => error,
        };
        let oversized = error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<OversizedSourceFile>())
            .expect("capture error carries the oversized source path");
        assert_eq!(oversized.rel_path, Path::new("large.txt"));
        let blob_oid = git2::Oid::hash_object(git2::ObjectType::Blob, b"abc").unwrap();
        let private_git_dir = objects
            .with_repository(|repo| repo.path().to_path_buf())
            .unwrap();
        let private = git2::Repository::open_bare(&private_git_dir).unwrap();
        assert!(!private.odb().unwrap().exists(blob_oid));

        // A multi-byte UTF-8 sequence split across a classifier chunk boundary
        // must not be mistaken for binary. This file is valid UTF-8 with a NUL
        // byte, so it is text and must still be refused.
        let boundary = tempfile::tempdir().unwrap();
        let mut bytes = vec![b'a'; 64 * 1024 - 1];
        bytes[0] = 0;
        bytes.extend_from_slice(&[0xc3, 0xa9]);
        std::fs::write(boundary.path().join("split.txt"), &bytes).unwrap();
        let objects = RevisionObjectDatabase::new_ephemeral(&[]).unwrap();
        let error = match SavedDiskCapture::capture(boundary.path(), &objects, 4) {
            Ok(_) => panic!("a split UTF-8 sequence must not classify as binary"),
            Err(error) => error,
        };
        assert!(
            error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<OversizedSourceFile>())
                .is_some()
        );

        // A `.bifrostignore` match does not remove the file from `all_files`:
        // the decoded-source post-check already refused an oversized ignored
        // file before capture had a limit. The capture pre-check must agree,
        // for a dirty Git root, a non-Git root, and a clean committed file.
        // `large.txt` is 11 bytes and the rule file is exactly 10, so the
        // limit refuses only the ignored source.
        for (label, git, committed) in [
            ("git-untracked", true, false),
            ("non-git", false, false),
            ("git-committed", true, true),
        ] {
            let ignored = tempfile::tempdir().unwrap();
            let root = ignored.path();
            std::fs::write(root.join(".bifrostignore"), "large.txt\n").unwrap();
            std::fs::write(root.join("large.txt"), "0123456789A").unwrap();
            std::fs::write(root.join("small.rs"), "x").unwrap();
            if git {
                let repo = git2::Repository::init(root).unwrap();
                if committed {
                    let signature =
                        git2::Signature::now("bifrost-test", "test@example.invalid").unwrap();
                    crate::test_git_support::commit_all_without_parent(&repo, "init", &signature);
                }
            }
            let mut options = ExtensionWorkspaceOptions::new(root);
            let mut values = options.limits.values();
            values.source_bytes = 10;
            options.limits = ExtensionLimits::new(values).unwrap();
            let error = match ExtensionWorkspace::open(
                options,
                &brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests(),
            ) {
                Err(ExtensionWorkspaceError::Project(message)) => message,
                _ => panic!("{label}: expected the ignored oversized source to be refused"),
            };
            assert_eq!(
                &*error, "source exceeds extension open limit: large.txt",
                "{label}"
            );

            // The same file and limit with no capture pre-check, so only the
            // decoded-source post-check can refuse it.
            let root = root.canonicalize().unwrap();
            let alternates: Vec<_> = brokk_bifrost_analysis::gitblob::discover(&root)
                .map(|repo| vec![repo.commondir().join("objects")])
                .unwrap_or_default();
            let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&alternates).unwrap());
            let capture = SavedDiskCapture::capture(&root, &objects, u64::MAX).unwrap();
            let image = RevisionImageProject::from_tree(
                objects,
                capture.tree_oid,
                root.clone(),
                TreeScope::Whole,
                HostExternalContext {
                    host_root: Some(root),
                    ..Default::default()
                },
                capture.omissions,
                None,
            )
            .unwrap();
            let project: Arc<dyn Project> = Arc::new(image);
            let files = project.all_files_shared().unwrap();
            assert!(
                files
                    .iter()
                    .any(|file| file.rel_path() == Path::new("large.txt")),
                "{label}: .bifrostignore must not remove the file from all_files"
            );
            let error = match workspace_identities_for(
                project.as_ref(),
                &files,
                &AnalyzerConfig::default(),
                10,
            ) {
                Err(ExtensionWorkspaceError::Project(message)) => message,
                _ => panic!("{label}: the post-check must refuse the ignored source"),
            };
            assert_eq!(
                &*error, "source exceeds extension open limit: large.txt",
                "{label}"
            );
        }
    }

    #[test]
    fn workspace_identity_and_diagnostics_read_each_source_once() {
        use brokk_bifrost_analysis::analyzer::{
            FilesystemProject, Language, ProjectSourceSnapshot,
        };
        use std::collections::BTreeSet;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingProject {
            inner: FilesystemProject,
            reads: AtomicUsize,
        }
        impl Project for CountingProject {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(path)
            }
            fn read_source_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectSourceSnapshot> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                self.inner.read_source_snapshot(file)
            }
        }
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("source.ts"), SOURCE).unwrap();
        std::fs::write(temp.path().join("binary.bin"), [0xff, 0]).unwrap();
        let project = CountingProject {
            inner: FilesystemProject::new(temp.path()).unwrap(),
            reads: AtomicUsize::new(0),
        };
        let files = project.all_files().unwrap();
        let (_, diagnostics) =
            workspace_identities_for(&project, &files, &AnalyzerConfig::default(), usize::MAX)
                .unwrap();
        assert_eq!(project.reads.load(Ordering::Relaxed), files.len());
        assert_eq!(diagnostics.len(), 1);
        assert!(diagnostics[0].message.contains("binary.bin"));
    }

    #[test]
    fn extension_open_includes_edited_submodule_source() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let root = temp.path().join("root");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let child = git2::Repository::init(&source).unwrap();
        write_project(&source);
        commit_all(&child);
        let _parent = git2::Repository::init(&root).unwrap();
        let add = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["-c", "protocol.file.allow=always", "submodule", "add", "--"])
            .arg(&source)
            .arg("vendor/child")
            .output()
            .unwrap();
        assert!(
            add.status.success(),
            "{}",
            String::from_utf8_lossy(&add.stderr)
        );
        let changed = "export function answer() { return 43; }\n";
        std::fs::write(root.join("vendor/child/app.ts"), changed).unwrap();
        let workspace = open(&root, false);
        let project = workspace.analyzer.analyzer().project();
        let file = project
            .file_by_rel_path(Path::new("vendor/child/app.ts"))
            .unwrap();
        assert_eq!(project.read_source(&file).unwrap(), changed);
        assert_eq!(
            provider(&workspace)
                .structural_facts(&file)
                .unwrap()
                .source(),
            changed
        );
    }

    #[test]
    fn extension_open_tracks_materialized_skip_worktree_source() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let repo = git2::Repository::init(root).unwrap();
        write_project(root);
        commit_all(&repo);
        let mark = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(["update-index", "--skip-worktree", "app.ts"])
            .output()
            .unwrap();
        assert!(
            mark.status.success(),
            "{}",
            String::from_utf8_lossy(&mark.stderr)
        );
        std::fs::remove_file(root.join("app.ts")).unwrap();
        let absent = open(root, false);
        assert!(
            absent
                .analyzer
                .analyzer()
                .project()
                .file_by_rel_path(Path::new("app.ts"))
                .is_none()
        );
        let edited = "export function answer() { return 43; }\n";
        std::fs::write(root.join("app.ts"), edited).unwrap();
        let present = open(root, false);
        let project = present.analyzer.analyzer().project();
        let file = project.file_by_rel_path(Path::new("app.ts")).unwrap();
        assert_eq!(project.read_source(&file).unwrap(), edited);
    }

    #[test]
    fn tree_extension_build_uses_captured_source_after_disk_deletion() {
        for persisted in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            write_project(&root);
            let objects = Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).unwrap());
            let capture = SavedDiskCapture::capture(&root, &objects, u64::MAX).unwrap();
            let image = RevisionImageProject::from_tree(
                objects,
                capture.tree_oid,
                root.clone(),
                TreeScope::Whole,
                HostExternalContext {
                    host_root: Some(root.clone()),
                    ..Default::default()
                },
                capture.omissions,
                persisted.then(|| root.clone()),
            )
            .unwrap();
            let identities = image.blob_identities();
            let project: Arc<dyn Project> = Arc::new(image);
            std::fs::remove_file(root.join("app.ts")).unwrap();
            let budget = brokk_bifrost_analysis::retention_budget::RetentionBudget::for_tests();
            let (analyzer, _) = if persisted {
                WorkspaceAnalyzer::build_persisted_with_tier_access(
                    project,
                    AnalyzerConfig::default(),
                    &budget,
                    Some(identities),
                )
                .unwrap()
            } else {
                WorkspaceAnalyzer::build_ephemeral_with_tier_access_footgun(
                    project,
                    AnalyzerConfig::default(),
                    &budget,
                    Some(identities),
                )
                .unwrap()
            };
            let file = ProjectFile::new(root, "app.ts");
            let provider = &analyzer.analyzer().structural_fact_providers()[0];
            assert_eq!(
                provider.structural_facts(&file).unwrap().source(),
                SOURCE,
                "persisted={persisted}"
            );
        }
    }
}
