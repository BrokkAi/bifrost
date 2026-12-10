use crate::analyzer::semantic_model::{
    CatalogError, ResolvedActiveSemanticModels, SemanticModelActivationEvidence,
    SemanticModelActivationStatus, SemanticPackCatalog, SessionPackSource, SessionPackSourceKind,
    SourceFormat, compile_source,
};
pub use brokk_bifrost_semantic_model::analyzer::semantic_model::authoring::*;
use std::fs;
use std::path::Path;
/// Discover, compile, and register the reviewed workspace-local semantic
/// models beneath `workspace_root` into `catalog`.
///
/// This is the one route every host uses for `.bifrost/semantic-models/`: the
/// MCP bind path, the CLI policy runner through the pack-activation
/// transaction, and the LSP through the same transaction. Each accepted file
/// becomes an [`SessionPackSourceKind::EphemeralWorkspace`] session pack whose
/// source id names the path and the reviewed source digest, so activation
/// provenance says the model came from the workspace.
///
/// Registration is not activation. The caller still has to put the returned
/// evidence into its activation request, and a `review_required` pack still
/// needs an explicit compatible `Enable` control before it becomes active.
/// [`workspace_semantic_models_not_active`] proves what actually happened.
pub fn register_workspace_semantic_models(
    workspace_root: &Path,
    catalog: &SemanticPackCatalog,
    options: WorkspaceSemanticModelOptions,
) -> Result<WorkspaceSemanticModelRegistration, WorkspaceSemanticModelRegistrationError> {
    register_workspace_semantic_models_for_root(workspace_root, workspace_root, catalog, options)
}

/// Discover and read workspace-local semantic models from `disk_root`, tagging
/// the catalog session registration with `workspace_root` (which differs from
/// `disk_root` when a tree-backed project falls back to its host checkout root).
pub(crate) fn register_workspace_semantic_models_for_root(
    disk_root: &Path,
    workspace_root: &Path,
    catalog: &SemanticPackCatalog,
    options: WorkspaceSemanticModelOptions,
) -> Result<WorkspaceSemanticModelRegistration, WorkspaceSemanticModelRegistrationError> {
    register_discovered_workspace_models(
        workspace_root,
        discover_workspace_semantic_models(disk_root, options),
        |path| fs::read(disk_root.join(Path::new(path))),
        catalog,
        options,
    )
}

/// [`register_workspace_semantic_models`] for a tree-backed project: the models
/// are the tree's own `.bifrost/semantic-models/` members, discovered and read
/// through the project, never from a directory on disk.
pub fn register_project_semantic_models(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    catalog: &SemanticPackCatalog,
    options: WorkspaceSemanticModelOptions,
) -> Result<WorkspaceSemanticModelRegistration, WorkspaceSemanticModelRegistrationError> {
    register_discovered_workspace_models(
        project.root(),
        discover_workspace_semantic_models_in_project(project, options),
        |path| {
            project.read_disk_bytes(&brokk_bifrost_core::analyzer::ProjectFile::new(
                project.root(),
                path,
            ))
        },
        catalog,
        options,
    )
}

fn register_discovered_workspace_models(
    workspace_root: &Path,
    report: WorkspaceSemanticModelReport,
    read_source: impl Fn(&str) -> std::io::Result<Vec<u8>>,
    catalog: &SemanticPackCatalog,
    options: WorkspaceSemanticModelOptions,
) -> Result<WorkspaceSemanticModelRegistration, WorkspaceSemanticModelRegistrationError> {
    if !report.complete {
        return Err(
            WorkspaceSemanticModelRegistrationError::DiscoveryIncomplete {
                report: Box::new(report),
            },
        );
    }
    if !report.enabled {
        return Ok(WorkspaceSemanticModelRegistration::default());
    }

    let mut registration = WorkspaceSemanticModelRegistration {
        enabled: true,
        models: Vec::with_capacity(report.files.len()),
        evidence: Vec::with_capacity(report.files.len()),
    };
    for file in report.files {
        let format = match file.source_format.as_str() {
            "json" => SourceFormat::Json,
            "yaml" => SourceFormat::Yaml,
            value => {
                return Err(
                    WorkspaceSemanticModelRegistrationError::UnsupportedSourceFormat {
                        path: file.path,
                        format: value.to_owned(),
                    },
                );
            }
        };
        let bytes = read_source(&file.path).map_err(|source| {
            WorkspaceSemanticModelRegistrationError::ReadFailed {
                path: file.path.clone(),
                source,
            }
        })?;
        let compiled =
            compile_source(format, &bytes, &options.compiler).map_err(|diagnostics| {
                WorkspaceSemanticModelRegistrationError::CompileFailed {
                    path: file.path.clone(),
                    diagnostics,
                }
            })?;
        let source_id = format!("workspace:{}#sha256={}", file.path, file.source_sha256);
        let manifest_digest = catalog
            .register_workspace_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::EphemeralWorkspace,
                    source_id,
                },
                workspace_root,
            )
            .map_err(
                |source| WorkspaceSemanticModelRegistrationError::RegistrationFailed {
                    path: file.path.clone(),
                    source,
                },
            )?;
        registration.evidence.push(SemanticModelActivationEvidence {
            authored_block: None,
            language: compiled.manifest.language.clone(),
            ecosystem: compiled.manifest.ecosystem.clone(),
            package: None,
            module: None,
            toolchain: None,
            target: None,
            configuration: Some(compiled.manifest.pack_id.clone()),
            production_input_digest: None,
            verified_raw_artifacts: Vec::new(),
        });
        registration.models.push(RegisteredWorkspaceSemanticModel {
            path: file.path,
            pack_id: compiled.manifest.pack_id.clone(),
            manifest_digest,
        });
    }
    Ok(registration)
}

/// Prove that every registered workspace model reached the active set.
///
/// A registered model that never activates is invisible, and an invisible
/// model decides verdicts by its absence. Hosts call this straight after
/// activation and report what comes back; the empty result is the proof.
pub fn workspace_semantic_models_not_active<'a>(
    models: &'a [RegisteredWorkspaceSemanticModel],
    active: &'a ResolvedActiveSemanticModels,
) -> Vec<InactiveWorkspaceSemanticModel<'a>> {
    let mut inactive = Vec::new();
    for model in models {
        if active
            .shards()
            .iter()
            .any(|shard| shard.manifest.content_sha256 == model.manifest_digest)
        {
            continue;
        }
        let explanation = active
            .activation_report()
            .explanations
            .iter()
            .find(|explanation| explanation.manifest_digest == model.manifest_digest);
        inactive.push(InactiveWorkspaceSemanticModel {
            model,
            status: explanation.map(|explanation| explanation.status),
            reason: explanation.map(|explanation| explanation.reason.as_str()),
        });
    }
    inactive
}

pub fn semantic_model_inventory(
    catalog: &SemanticPackCatalog,
    active: Option<&ResolvedActiveSemanticModels>,
    max_packs: usize,
) -> Result<SemanticModelInventoryReport, CatalogError> {
    let catalog_inventory = catalog.inventory_bounded(max_packs)?;
    let mut active_packs = Vec::new();
    let mut activation_explanations = Vec::new();
    if let Some(active) = active {
        for shard in active.shards() {
            let explanation = active
                .activation_report()
                .explanations
                .iter()
                .find(|explanation| {
                    explanation.manifest_digest == shard.manifest.content_sha256
                        && explanation.shard_id == shard.descriptor.shard_id
                        && explanation.source_kind == shard.source_kind
                        && explanation.source_id == shard.source_id
                        && explanation.status == SemanticModelActivationStatus::Active
                });
            active_packs.push(ActiveSemanticModelInventory {
                manifest_content_sha256: shard.manifest.content_sha256.clone(),
                manifest_semantic_sha256: shard.manifest.semantic_sha256.clone(),
                pack_id: shard.manifest.pack_id.clone(),
                pack_version: shard.manifest.version.clone(),
                shard_id: shard.descriptor.shard_id.clone(),
                payload_kind: payload_kind_name(shard.descriptor.payload_kind).to_owned(),
                source_kind: shard.source_kind.as_str().to_owned(),
                source_id: shard.source_id.clone(),
                activation_status: "active".to_owned(),
                activation_reason: explanation
                    .map(|explanation| explanation.reason.clone())
                    .unwrap_or_else(|| "selected by active semantic-model resolution".to_owned()),
                matched_evidence: inventory_evidence(&shard.matched_evidence),
                provenance: shard.manifest.provenance.clone(),
                completeness: shard.completeness(),
            });
        }
        for explanation in &active.activation_report().explanations {
            activation_explanations.push(SemanticModelInventoryExplanation {
                manifest_content_sha256: explanation.manifest_digest.clone(),
                pack_id: explanation.pack_id.clone(),
                shard_id: explanation.shard_id.clone(),
                source_kind: explanation.source_kind.as_str().to_owned(),
                source_id: explanation.source_id.clone(),
                status: activation_status_name(explanation.status).to_owned(),
                reason: explanation.reason.clone(),
            });
        }
    }
    active_packs.sort_by(|left, right| {
        left.pack_id
            .cmp(&right.pack_id)
            .then_with(|| left.pack_version.cmp(&right.pack_version))
            .then_with(|| left.shard_id.cmp(&right.shard_id))
            .then_with(|| left.source_kind.cmp(&right.source_kind))
            .then_with(|| left.source_id.cmp(&right.source_id))
    });
    activation_explanations.sort_by(|left, right| {
        left.pack_id
            .cmp(&right.pack_id)
            .then_with(|| left.shard_id.cmp(&right.shard_id))
            .then_with(|| left.status.cmp(&right.status))
            .then_with(|| left.source_kind.cmp(&right.source_kind))
            .then_with(|| left.source_id.cmp(&right.source_id))
    });
    Ok(SemanticModelInventoryReport {
        format: SEMANTIC_MODEL_INVENTORY_FORMAT,
        complete: catalog_inventory.complete,
        installed: catalog_inventory.packs,
        active: active_packs,
        activation_explanations,
    })
}
