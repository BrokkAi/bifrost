//! Bounded, files-only Cargo evidence using the #2442 discovery envelope.
//!
//! This producer is separate from artifact-backed pack production. Its rows
//! have no artifacts or selected target/configuration; only exact crates.io
//! lock associations become package activation evidence
//! (the lock activation projection). Consumers must
//! preserve `evidence.kind` and association uncertainty when projecting them into
//! the shared durable dependency/query contract. Nothing is retained on an
//! analyzer, and queries must consume persisted rows rather than call acquisition.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use brokk_bifrost_rust::cargo_config::{
    RustCargoConfigDocument, RustCargoConfigSourceEffect, RustCargoConfiguration,
    is_cargo_configuration_path,
};
use brokk_bifrost_rust::cargo_manifest::RustCargoManifestDocument;
use brokk_bifrost_rust::cargo_routes::{
    RustCargoDependencyKind, cargo_dependency_directory_with, cargo_dependency_tables_with_kind,
    cargo_dependency_value, cargo_package_edition, cargo_package_string, cargo_selected_path,
    cargo_selected_workspace_directory,
};
use semver::{Version, VersionReq};
use toml_edit::ImDocument;

use crate::analyzer::rust::dependency_discovery::CargoLockPackage;

use crate::analyzer::rust::toolchain_evidence::push_rust_toolchain_evidence;

use crate::analyzer::rust::dependency_discovery::CargoLockfile;

use crate::analyzer::rust::dependency_discovery::cargo_lock_reference;

use crate::analyzer::rust::dependency_discovery::decode_cargo_lockfile;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;

use crate::analyzer::semantic_model::{
    BoundedDependencyDiagnostics, CatalogCoordinate, DependencyCondition,
    DependencyDiscoveryOutcome, DependencyEvidence, DependencyEvidenceGap,
    DependencyEvidenceGapKind, DependencyEvidenceKind, DependencyFileEvidence,
    DependencyFileEvidenceLimits, DependencyPackDiagnostic, DependencyPackLimits,
    DependencyProvenance, ResolvedDependency, SemanticModelActivationEvidence,
};
use brokk_bifrost_analysis::analyzer::dependency_support::{
    PackageVersionActivation, workspace_version_activations,
};
use brokk_bifrost_analysis::analyzer::dependency_support::{
    dependency_diagnostic as diagnostic, dependency_provenance_entry as entry,
    recorded_reads_diagnostic, select_dependency_input_snapshots,
};

use crate::analyzer::topology::DependencyScope;

use brokk_bifrost_analysis::analyzer::topology::TopologyCompleteness;

use brokk_bifrost_analysis::analyzer::topology::{
    TopologyBuildSystem, TopologyEntity, TopologyEntityAttributes,
};

use brokk_bifrost_analysis::analyzer::topology::TopologyEntityKind;

use brokk_bifrost_analysis::analyzer::topology::TopologyProvenance;

use brokk_bifrost_analysis::analyzer::topology::TopologyProvenanceKind;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Acquire selected disk/overlay snapshots without invoking any Cargo tool.
/// All maps are bounded by the supplied limits and live only for this request.
/// The result is static evidence, not a semantic-pack activation request.
fn acquire_cargo_discovery_rows(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> (
    DependencyDiscoveryOutcome,
    usize,
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    RustCargoConfiguration,
) {
    acquire_cargo_discovery_rows_with_configuration(project, limits, cancellation, None)
}

pub(super) fn acquire_cargo_discovery_rows_with_configuration(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    recorded: Option<&RustCargoConfiguration>,
) -> (
    DependencyDiscoveryOutcome,
    usize,
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    RustCargoConfiguration,
) {
    acquire_cargo_rows_with_projection_limits(project, limits, limits, cancellation, recorded)
}

// Activation must see the complete candidate inventory, independently of the
// artifact preparation budget and the file-evidence row budget. The input
// selection and configuration retain the caller's original limits.
#[cfg(test)]
fn acquire_cargo_activation_rows_with_configuration(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    recorded: Option<&RustCargoConfiguration>,
) -> (
    DependencyDiscoveryOutcome,
    usize,
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    RustCargoConfiguration,
) {
    let (outcome, bytes, selected, config, _) =
        acquire_cargo_activation_rows_with_configuration_and_barriers(
            project,
            limits,
            cancellation,
            recorded,
            None,
        );
    (outcome, bytes, selected, config)
}

#[derive(Default)]
pub(super) struct CargoActivationBarriersOutcome {
    pub(super) cargo_barrier_triggered: bool,
    pub(super) selection_incomplete: bool,
    pub(super) suppressed_barrier_errors: usize,
}

pub(super) fn acquire_cargo_activation_rows_with_configuration_and_barriers(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    recorded: Option<&RustCargoConfiguration>,
    barriers: Option<&super::dependency_discovery::SelectedRustActivationBarriers>,
) -> (
    DependencyDiscoveryOutcome,
    usize,
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    RustCargoConfiguration,
    CargoActivationBarriersOutcome,
) {
    let projection_limits = DependencyPackLimits {
        max_dependencies: limits.max_activation_inventory_rows,
        ..*limits
    };
    acquire_cargo_rows_with_projection_limits_and_barriers(
        project,
        limits,
        &projection_limits,
        cancellation,
        recorded,
        barriers,
    )
}

fn acquire_cargo_rows_with_projection_limits(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    projection_limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    recorded: Option<&RustCargoConfiguration>,
) -> (
    DependencyDiscoveryOutcome,
    usize,
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    RustCargoConfiguration,
) {
    let (outcome, bytes, selected, config, _) =
        acquire_cargo_rows_with_projection_limits_and_barriers(
            project,
            limits,
            projection_limits,
            cancellation,
            recorded,
            None,
        );
    (outcome, bytes, selected, config)
}

fn acquire_cargo_rows_with_projection_limits_and_barriers(
    project: &dyn Project,
    limits: &DependencyPackLimits,
    projection_limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    recorded: Option<&RustCargoConfiguration>,
    barriers: Option<&super::dependency_discovery::SelectedRustActivationBarriers>,
) -> (
    DependencyDiscoveryOutcome,
    usize,
    Vec<(ProjectFile, ProjectSourceSnapshot)>,
    RustCargoConfiguration,
    CargoActivationBarriersOutcome,
) {
    use brokk_bifrost_analysis::analyzer::dependency_support as input_support;
    use brokk_bifrost_analysis::analyzer::dependency_support::refuse_external_discovery_reads;
    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolver;
    if barriers.is_some()
        && (cancellation.is_some_and(CancellationToken::is_cancelled)
            || barriers.is_some_and(|b| b.is_cancelled()))
    {
        refuse_external_discovery_reads();
        let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
        outcome.complete = false;
        outcome.cancelled = true;
        return (
            outcome,
            0,
            Vec::new(),
            recorded.cloned().unwrap_or_default(),
            CargoActivationBarriersOutcome::default(),
        );
    }
    let mut diagnostics = BoundedDependencyDiagnostics::new(limits);
    let mut barrier_unavailable_count = 0_usize;
    let mut cargo_barrier_triggered = false;
    let mut cargo_config_or_manifest_barrier =
        barriers.is_some_and(|b| b.has_cargo_config_or_manifest_unavailable());
    let mut barrier_suppressed_during_selection = 0_usize;
    let is_input = |path: &Path| {
        DependencyResolver::is_discovery_candidate(
            &crate::analyzer::rust::dependency_packs::CargoDependencyResolver,
            path,
        )
    };
    let blocked = barriers.is_some_and(|b| b.has_cargo_unavailable());
    let (mut selected, bytes, cancelled) = if blocked {
        (Vec::new(), 0, false)
    } else if barriers.is_none() {
        select_dependency_input_snapshots(
            project,
            "Cargo",
            "rust",
            |_| true,
            is_input,
            limits,
            cancellation,
            &mut diagnostics,
        )
    } else {
        input_support::select_dependency_input_snapshots_with_path_limits(
            project,
            "Cargo",
            "rust",
            |_| true,
            cargo_input,
            limits,
            cancellation,
            &mut diagnostics,
            |path| barriers.and_then(|b| b.input_max_bytes(path)),
            |file, diagnostics| {
                refuse_external_discovery_reads();
                barrier_unavailable_count += 1;
                cargo_barrier_triggered = true;
                cargo_config_or_manifest_barrier |=
                    file.rel_path().file_name() != Some(std::ffi::OsStr::new("Cargo.lock"));
                let before = diagnostics.suppressed.errors;
                diagnostics.push(diagnostic(
                    "rust.cargo.unavailable",
                    Some(&project.root().join(file.rel_path())),
                    "Cargo input exceeds capture byte limit",
                ));
                barrier_suppressed_during_selection +=
                    diagnostics.suppressed.errors.saturating_sub(before);
            },
        )
    };
    if barriers.is_some()
        && (cancelled || cancellation.is_some_and(CancellationToken::is_cancelled))
    {
        refuse_external_discovery_reads();
        let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
        outcome.complete = false;
        outcome.cancelled = true;
        return (
            outcome,
            0,
            Vec::new(),
            recorded.cloned().unwrap_or_default(),
            CargoActivationBarriersOutcome::default(),
        );
    }
    if barriers.is_some() {
        selected.retain(|(file, _)| {
            if cargo_input(file.rel_path())
                && brokk_bifrost_core::path_utils::exact_rel_path_key(file.rel_path()).is_none()
            {
                refuse_external_discovery_reads();
                cargo_barrier_triggered = true;
                cargo_config_or_manifest_barrier |=
                    file.rel_path().file_name() != Some(std::ffi::OsStr::new("Cargo.lock"));
                barrier_unavailable_count += 1;
                let before = diagnostics.suppressed.errors;
                diagnostics.push(diagnostic(
                    "rust.cargo.unavailable",
                    Some(&project.root().join(file.rel_path())),
                    "Cargo input path cannot be represented exactly",
                ));
                barrier_suppressed_during_selection +=
                    diagnostics.suppressed.errors.saturating_sub(before);
                false
            } else {
                true
            }
        });
    }
    let suppressed_selection_errors = diagnostics
        .suppressed
        .errors
        .saturating_sub(barrier_suppressed_during_selection);
    if let Some(barriers) = barriers {
        if barriers.is_store_unavailable() {
            cargo_barrier_triggered = true;
            cargo_config_or_manifest_barrier = true;
            refuse_external_discovery_reads();
            barrier_unavailable_count += 1;
            diagnostics.push(diagnostic(
                "rust.cargo.unavailable",
                None,
                "selected Rust configuration state could not be read",
            ));
        }
        for (path, cause) in barriers.unavailable().into_iter().flatten() {
            if cargo_input(Path::new(path)) {
                cargo_barrier_triggered = true;
                cargo_config_or_manifest_barrier |=
                    Path::new(path).file_name() != Some(std::ffi::OsStr::new("Cargo.lock"));
                refuse_external_discovery_reads();
                barrier_unavailable_count += 1;
                diagnostics.push(diagnostic(
                    "rust.cargo.unavailable",
                    Some(&project.root().join(path)),
                    format!("Cargo input is unavailable ({cause:?})"),
                ));
            }
        }
    }
    let (selection_diagnostics, selection_suppressed) = diagnostics.finish();
    let selection_incomplete_other = cancelled
        || selection_diagnostics
            .iter()
            .any(|d| d.code != "rust.cargo.unavailable")
        || suppressed_selection_errors > 0
        || selection_suppressed.warnings > 0;
    let incomplete_selection = cancelled
        || !selection_diagnostics.is_empty()
        || selection_suppressed.errors > 0
        || selection_suppressed.warnings > 0;
    let mut diagnostics = BoundedDependencyDiagnostics::new(limits);
    for diagnostic in selection_diagnostics {
        diagnostics.push(diagnostic);
    }
    let mut configuration = recorded.cloned().unwrap_or_else(|| {
        if barriers.is_some() {
            RustCargoConfiguration::unknown_acquired()
        } else {
            super::cargo_configuration_acquisition::acquire(project, &selected, limits)
                .configuration
        }
    });
    if cargo_config_or_manifest_barrier {
        configuration = configuration
            .with_acquisition_complete(false)
            .with_unclassified_inputs();
    }
    if recorded.is_none() && incomplete_selection {
        // Bounded project selection may have omitted another Cargo owner's
        // context. Only a separately recorded complete view can close it.
        configuration = configuration.with_acquisition_complete(false);
    }
    let mut outcome = cargo_file_discovery_rows_with_configuration(
        project.root(),
        project.root(),
        &selected,
        &configuration,
        projection_limits,
        cancellation,
    );
    for entry in outcome.diagnostics.drain(..) {
        diagnostics.push(entry);
    }
    let (entries, suppressed) = diagnostics.finish();
    // Preserve both independently bounded diagnostic sets' omission counts.
    outcome.suppressed_diagnostics += suppressed;
    outcome.suppressed_diagnostics += selection_suppressed;
    outcome.diagnostics = entries;
    outcome.cancelled |= cancelled;
    outcome.complete &= outcome.diagnostics.is_empty()
        && outcome.suppressed_diagnostics.errors == 0
        && !outcome.cancelled;
    let retained = outcome
        .diagnostics
        .iter()
        .filter(|d| d.code == "rust.cargo.unavailable")
        .count();
    let suppressed = barrier_unavailable_count.saturating_sub(retained);
    (
        outcome,
        bytes as usize,
        selected,
        configuration,
        CargoActivationBarriersOutcome {
            cargo_barrier_triggered,
            selection_incomplete: barriers.is_some() && (blocked || selection_incomplete_other),
            suppressed_barrier_errors: suppressed,
        },
    )
}
pub(super) fn cargo_input(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("Cargo.toml" | "Cargo.lock")
    ) || (path
        .parent()
        .is_some_and(|parent| parent.ends_with(".cargo"))
        && matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("config" | "config.toml")
        ))
}

/// Project a bounded set of immutable Cargo snapshots. The caller selects the
/// input files; this function never reads disk, environment, or build artifacts.
/// Duplicate paths and lossy-decoded snapshots are rejected explicitly.
fn ignored_legacy_config(path: &Path, selected: &[(ProjectFile, ProjectSourceSnapshot)]) -> bool {
    path.file_name().is_some_and(|name| name == "config.toml")
        && selected.iter().any(|(file, _)| {
            file.rel_path().parent() == path.parent()
                && file
                    .rel_path()
                    .file_name()
                    .is_some_and(|name| name == "config")
        })
}

/// A snapshot-only view is incomplete until acquisition establishes all layers.
fn selected_cargo_configuration(
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
) -> RustCargoConfiguration {
    let mut unclassified = false;
    let mut seen = std::collections::BTreeSet::new();
    let documents = selected
        .iter()
        .filter_map(|(file, snapshot)| {
            if !is_cargo_configuration_path(file.rel_path())
                || ignored_legacy_config(file.rel_path(), selected)
            {
                return None;
            }
            if !seen.insert(file.rel_path()) {
                unclassified = true;
                return None;
            }
            let actual =
                git2::Oid::hash_object(git2::ObjectType::Blob, snapshot.source().as_bytes()).ok();
            let parsed = RustCargoConfigDocument::from_source_bytes(snapshot.source().as_bytes());
            if actual != Some(snapshot.oid()) || parsed.is_err() {
                unclassified = true;
                return None;
            }
            Some((file.rel_path().to_path_buf(), parsed.unwrap()))
        })
        .collect::<Vec<_>>();
    let configuration = RustCargoConfiguration::from_files(documents);
    if unclassified {
        configuration.with_unclassified_inputs()
    } else {
        configuration
    }
}

#[cfg(test)]
fn cargo_file_discovery_rows(
    root: &Path,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyDiscoveryOutcome {
    // Closed unit fixtures explicitly supply their entire modeled config view.
    let configuration = selected_cargo_configuration(selected).with_acquisition_complete(true);
    cargo_file_discovery_rows_with_configuration(
        root,
        root,
        selected,
        &configuration,
        limits,
        cancellation,
    )
}

fn cargo_file_discovery_rows_with_configuration(
    snapshot_root: &Path,
    root: &Path,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    configuration: &RustCargoConfiguration,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyDiscoveryOutcome {
    let mut diagnostics = BoundedDependencyDiagnostics::new(limits);
    if !selected.iter().any(|(file, _)| {
        matches!(
            file.rel_path().file_name().and_then(|n| n.to_str()),
            Some("Cargo.toml" | "Cargo.lock")
        )
    }) {
        diagnostics.push(diagnostic(
            "rust.cargo.missing_inputs",
            None,
            "no Cargo manifest or lockfile is selected; dependency evidence is missing",
        ));
    }
    let mut manifests = HashMap::default();
    let mut sources = HashMap::default();
    let mut documents = HashMap::default();
    let mut locks = HashMap::default();
    let mut rejected_documents = Vec::new();
    let mut needs_workspace_scan = false;
    let mut invalid_workspace_roots = BTreeSet::new();
    let mut rows = Vec::new();
    let mut retained_bytes = 0_u64;
    let mut total_bytes = 0_u64;
    let mut cancelled = false;
    let mut inputs = 0;
    for (file, snapshot) in selected.iter().filter(|(file, _)| {
        cargo_input(file.rel_path()) && !ignored_legacy_config(file.rel_path(), selected)
    }) {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            cancelled = true;
            break;
        }
        if inputs >= limits.max_source_files_per_artifact {
            diagnostics.push(diagnostic(
                "limit.cargo_files",
                None,
                "Cargo file count exceeds the dependency evidence limit",
            ));
            break;
        }
        inputs += 1;
        total_bytes = total_bytes.saturating_add(snapshot.source().len() as u64);
        if snapshot.source().len() as u64 > limits.producer.max_artifact_bytes
            || total_bytes > limits.max_total_artifact_bytes
        {
            diagnostics.push(diagnostic(
                "limit.artifact_bytes",
                Some(file.rel_path()),
                "selected Cargo snapshots exceed the byte budget",
            ));
            break;
        }
        if file.root() != snapshot_root
            || !file.rel_path().is_relative()
            || file
                .rel_path()
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            diagnostics.push(diagnostic(
                "rust.files.outside_workspace",
                Some(file.rel_path()),
                "Cargo input must belong to the selected workspace",
            ));
            continue;
        }
        if sources.contains_key(file.rel_path()) {
            diagnostics.push(diagnostic(
                "rust.files.duplicate_snapshot",
                Some(file.rel_path()),
                "multiple selected snapshots for one Cargo file",
            ));
            continue;
        }
        // Disk source decoding can be lossy; never relabel decoded bytes as the
        // exact original evidence. This also catches a custom mismatched OID.
        let actual = git2::Oid::hash_object(git2::ObjectType::Blob, snapshot.source().as_bytes())
            .expect("hashing selected Cargo bytes");
        if actual != snapshot.oid() {
            diagnostics.push(diagnostic(
                "rust.files.inexact_source",
                Some(file.rel_path()),
                "Cargo snapshot is not exact UTF-8 evidence",
            ));
            continue;
        }
        sources.insert(file.rel_path().to_path_buf(), snapshot);
        match ImDocument::parse(snapshot.source()) {
            Ok(document) => {
                documents.insert(file.rel_path().to_path_buf(), document);
            }
            Err(error) => {
                diagnostics.push(diagnostic(
                    "rust.files.invalid_toml",
                    Some(file.rel_path()),
                    if is_cargo_configuration_path(file.rel_path()) {
                        "invalid Cargo configuration".to_owned()
                    } else {
                        error.to_string()
                    },
                ));
                continue;
            }
        }
        let directory = file
            .rel_path()
            .parent()
            .expect("Cargo file has a parent")
            .to_path_buf();
        match file.rel_path().file_name().and_then(|name| name.to_str()) {
            Some("Cargo.toml") => match RustCargoManifestDocument::from_source(snapshot.source()) {
                Ok(manifest) => {
                    let invalid_workspace_dependencies = manifest
                        .get("workspace")
                        .and_then(toml::Value::as_table)
                        .is_some_and(|workspace| workspace.contains_key("dependencies"))
                        && manifest.validate_workspace_dependencies().is_err();
                    if invalid_workspace_dependencies {
                        invalid_workspace_roots.insert(file.rel_path().to_path_buf());
                    }
                    needs_workspace_scan |= invalid_workspace_dependencies
                        || manifest
                            .get("workspace")
                            .and_then(|workspace| workspace.get("exclude"))
                            .is_some()
                        || cargo_dependency_tables_with_kind(&manifest)
                            .into_iter()
                            .any(|(_, _, table)| {
                                table.values().any(|value| {
                                    value.get("workspace").and_then(toml::Value::as_bool)
                                        == Some(true)
                                })
                            });
                    match validate_manifest(&manifest) {
                        Ok(()) => {
                            manifests.insert(directory, manifest);
                        }
                        Err(error) => {
                            rejected_documents.push((file.rel_path().to_path_buf(), manifest));
                            diagnostics.push(diagnostic(
                                "rust.manifest.invalid_shape",
                                Some(file.rel_path()),
                                error,
                            ));
                        }
                    }
                }
                Err(error) => {
                    diagnostics.push(diagnostic(
                        "rust.manifest.invalid_toml",
                        Some(file.rel_path()),
                        error,
                    ));
                }
            },
            Some("Cargo.lock") => match decode_cargo_lockfile(snapshot.source(), file.rel_path()) {
                Ok(lock) => {
                    locks.insert(directory, lock);
                }
                Err(entry) => diagnostics.push(entry),
            },
            _ => {}
        }
    }
    if manifests.is_empty() {
        diagnostics.push(diagnostic(
            "rust.manifest.missing",
            None,
            "no readable selected Cargo manifest; absence of dependencies is unverified",
        ));
    }
    let mut check_cancellation = || {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            Err("Cargo evidence acquisition cancelled".to_owned())
        } else {
            Ok(())
        }
    };
    let mut failure_view_unavailable = false;
    let (selected_workspace, failures) = if needs_workspace_scan && !cancelled {
        let prepared = (|| {
            use brokk_bifrost_rust::selected_context::{
                RustSelectedManifestMount, RustTargetConfigurationWorkspace,
            };
            let mut mounts = Vec::new();
            let mount_documents = manifests
                .iter()
                .map(|(directory, manifest)| (directory.join("Cargo.toml"), manifest.clone()))
                .chain(rejected_documents);
            for (path, document) in mount_documents {
                check_cancellation()?;
                if let Ok(mount) = RustSelectedManifestMount::from_document(path, document) {
                    mounts.push(mount);
                }
            }
            check_cancellation()?;
            let workspace = if root.is_absolute() {
                RustTargetConfigurationWorkspace::new_with_project_root_and_check(
                    mounts,
                    root,
                    &mut check_cancellation,
                )?
            } else {
                RustTargetConfigurationWorkspace::new_with_check(mounts, &mut check_cancellation)?
            };
            let failures = workspace.workspace_failures(
                configuration,
                &invalid_workspace_roots,
                &mut check_cancellation,
            )?;
            Ok::<_, String>((workspace, failures))
        })();
        match prepared {
            Ok((workspace, failures)) => (Some(workspace), Some(failures)),
            Err(error) => {
                cancelled |= cancellation.is_some_and(CancellationToken::is_cancelled);
                failure_view_unavailable = true;
                diagnostics.push(diagnostic(
                    "rust.workspace.unresolved_failure_view",
                    None,
                    error,
                ));
                (None, None)
            }
        }
    } else {
        (None, None)
    };
    let mut invocation_failures = HashMap::default();
    let mut directories = manifests.keys().collect::<Vec<_>>();
    directories.sort();
    for directory in directories {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            cancelled = true;
            break;
        }
        let manifest = &manifests[directory];
        let path = directory.join("Cargo.toml");
        let failed_owner = failure_view_unavailable
            || failures
                .as_ref()
                .is_some_and(|failures| failures.affects_manifest(&path));
        if failed_owner {
            diagnostics.push(diagnostic(
                "rust.workspace.invalid",
                Some(&path),
                "Cargo workspace validation failed; dependency authority is incomplete",
            ));
        }
        let snapshot = sources[&path];
        let spans = &documents[&path];
        validate_members(directory, manifest, &manifests, &mut diagnostics);
        // A virtual workspace's dependency table is inheritance data, not a
        // declaration by every member or a dependency of the workspace itself.
        if manifest.package_name().is_none() {
            continue;
        }
        let workspace = match (&selected_workspace, &failures) {
            (Some(selected), Some(failures)) => selected.invocation_owner(&path, failures),
            _ => cargo_selected_workspace_directory(root, directory, manifest, &manifests),
        };
        if workspace.is_none() {
            diagnostics.push(diagnostic(
                "rust.workspace.unresolved_ownership",
                Some(&path),
                "Cargo workspace ownership is not established for this package",
            ));
        }
        let invocation_failure = workspace.as_deref().and_then(|workspace_root| {
            match (&selected_workspace, &failures) {
                (Some(selected), Some(failures)) => invocation_failures
                    .entry(workspace_root.to_path_buf())
                    .or_insert_with(|| {
                        use brokk_bifrost_rust::selected_context::ReachingClosureFailure;
                        selected
                            .validate_invocation(
                                workspace_root,
                                configuration,
                                failures,
                                &mut |_| false,
                                &mut check_cancellation,
                            )
                            .err()
                            .and_then(|error| match error {
                                ReachingClosureFailure::InvalidWorkspace(message) => {
                                    Some(("rust.workspace.invalid_invocation", message))
                                }
                                ReachingClosureFailure::WorkspaceUncertain(message) => {
                                    Some(("rust.workspace.unresolved_invocation", message))
                                }
                                ReachingClosureFailure::Transient(_)
                                | ReachingClosureFailure::Deterministic(_) => None,
                            })
                    })
                    .clone(),
                _ => None,
            }
        });
        if let Some((code, message)) = &invocation_failure {
            diagnostics.push(diagnostic(code, Some(&path), message.clone()));
        }
        let failed_workspace = failed_owner || invocation_failure.is_some();
        let membership = workspace.as_deref().is_some_and(|workspace| {
            workspace == directory || explicit_member(root, workspace, directory, &manifests)
        });
        let Some(owner) = member_entity(directory) else {
            diagnostics.push(diagnostic(
                "rust.workspace.invalid_identity",
                Some(&path),
                "project identity path is not a valid workspace-relative UTF-8 path".to_owned(),
            ));
            continue;
        };
        let mut declaration_count = 0;
        for (kind, target, table) in cargo_dependency_tables_with_kind(manifest) {
            for (alias, raw) in table {
                if rows.len() >= limits.max_dependencies {
                    // Recorded reads: a row count over the selected Cargo snapshots, which the read
                    // ledger records, and the acquired Cargo configuration, whose external reads
                    // are recorded and refuse when incomplete; the limits are compared by carry.
                    diagnostics.push(recorded_reads_diagnostic(
                        "limit.dependencies",
                        Some(&path),
                        format!(
                            "Cargo evidence row limit {} exceeded",
                            limits.max_dependencies
                        ),
                    ));
                    break;
                }
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    cancelled = true;
                    break;
                }
                let inherited = raw.get("workspace").and_then(toml::Value::as_bool) == Some(true);
                let effective = if inherited && (!membership || failed_owner) {
                    None
                } else {
                    cargo_dependency_value(root, directory, manifest, alias, raw, &manifests)
                        .filter(|(_, base)| !inherited || workspace.as_ref() == Some(base))
                };
                let mut provenance = vec![
                    entry("evidence.kind", "declared"),
                    entry("cargo.alias", alias),
                    entry("cargo.dependency_kind", kind_label(kind)),
                    entry("cargo.activation", "unresolved"),
                ];
                source_provenance(
                    &mut provenance,
                    &path,
                    snapshot,
                    declaration_span(spans, kind, target, alias),
                );
                provenance.push(entry(
                    "cargo.member_package",
                    manifest.package_name().expect("member package"),
                ));
                if membership {
                    if let Some(workspace) = &workspace {
                        provenance.push(entry(
                            "cargo.workspace_manifest",
                            display(&workspace.join("Cargo.toml")),
                        ));
                    }
                } else {
                    provenance.push(entry("cargo.workspace_membership", "unresolved"));
                }
                if let Some(workspace) = workspace
                    .as_ref()
                    .and_then(|workspace| manifests.get(workspace))
                {
                    for key in ["patch", "replace"] {
                        if let Some(declaration) = workspace.get(key) {
                            provenance
                                .push(entry(&format!("cargo.{key}_declaration"), declaration));
                        }
                    }
                }
                if let Some(target) = target {
                    provenance.push(entry("cargo.target_condition", target));
                }
                for (feature, values) in manifest
                    .get("features")
                    .and_then(toml::Value::as_table)
                    .into_iter()
                    .flatten()
                {
                    provenance.push(entry(
                        &format!("cargo.feature_declaration.{feature}"),
                        values.to_string(),
                    ));
                }
                let (value, base) = effective
                    .as_ref()
                    .map_or((raw, directory.as_path()), |(value, base)| {
                        (*value, base.as_path())
                    });
                if inherited {
                    provenance.push(entry("cargo.inherited", "true"));
                    if effective.is_some() {
                        let inherited_path = base.join("Cargo.toml");
                        provenance.push(entry("cargo.inherited_from", display(&inherited_path)));
                        if let Some(source) = sources.get(&inherited_path) {
                            provenance.push(entry("cargo.inherited_snapshot_oid", source.oid()));
                            let inherited_spans = &documents[&inherited_path];
                            if let Some(span) = inherited_spans
                                .get("workspace")
                                .and_then(|item| item.get("dependencies"))
                                .and_then(|item| item.get(alias))
                                .and_then(toml_edit::Item::span)
                            {
                                provenance.push(entry("cargo.inherited_start_byte", span.start));
                                provenance.push(entry("cargo.inherited_end_byte", span.end));
                            }
                        }
                    } else {
                        diagnostics.push(diagnostic(
                            "rust.manifest.unresolved_inheritance",
                            Some(&path),
                            format!(
                                "workspace dependency {alias} is not established for this member"
                            ),
                        ));
                    }
                }
                let path_base_unknown =
                    brokk_bifrost_rust::cargo_routes::cargo_dependency_path_base_unknown(value);
                if path_base_unknown {
                    diagnostics.push(diagnostic(
                        "rust.manifest.unresolved_path",
                        Some(&path),
                        format!("{alias}: Cargo dependency path base is not established"),
                    ));
                } else {
                    provenance.push(entry("cargo.source_base", display(base)));
                }
                if !path_base_unknown
                    && value
                        .get("path")
                        .and_then(toml::Value::as_str)
                        .is_some_and(|path| {
                            cargo_selected_path(root, base, Path::new(path)).is_none()
                        })
                {
                    diagnostics.push(diagnostic(
                        "rust.manifest.unresolved_path",
                        Some(&path),
                        format!("{alias}: dependency path is outside the selected project or cannot be represented"),
                    ));
                }
                let package = value
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(alias);
                let requirement = value
                    .as_str()
                    .or_else(|| value.get("version").and_then(toml::Value::as_str));
                if let Some(requirement) = requirement {
                    provenance.push(entry("cargo.version_requirement", requirement));
                }
                let version_requirement = requirement.map(VersionReq::parse).transpose();
                if let Err(error) = &version_requirement {
                    diagnostics.push(diagnostic(
                        "rust.manifest.invalid_version_requirement",
                        Some(&path),
                        format!("{alias}: {error}"),
                    ));
                }
                for key in [
                    "path",
                    "git",
                    "registry",
                    "registry-index",
                    "branch",
                    "tag",
                    "rev",
                ] {
                    if let Some(value) = value.get(key) {
                        provenance.push(entry(
                            &format!("cargo.{key}"),
                            value.as_str().expect("validated source setting"),
                        ));
                    }
                }
                let optional = raw
                    .get("optional")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                provenance.push(entry("cargo.optional", optional));
                let default_features = if inherited && effective.is_some() {
                    let edition = cargo_package_edition(root, directory, manifest, &manifests)
                        .expect("validated inherited dependency has a known edition");
                    brokk_bifrost_rust::cargo_manifest::inherited_dependency_default_features(
                        value, raw, &edition,
                    )
                } else {
                    value
                        .get("default-features")
                        .or_else(|| value.get("default_features"))
                        .and_then(toml::Value::as_bool)
                        .unwrap_or(true)
                };
                // Retain both the effective value and the member's authored setting.
                provenance.push(entry("cargo.default_features", default_features));
                if let Some(setting) = raw
                    .get("default-features")
                    .or_else(|| raw.get("default_features"))
                {
                    provenance.push(entry("cargo.member_default_features", setting));
                }
                for features in [
                    value.get("features"),
                    inherited.then(|| raw.get("features")).flatten(),
                ]
                .into_iter()
                .flatten()
                {
                    for feature in features.as_array().expect("validated dependency features") {
                        provenance.push(entry(
                            "cargo.requested_feature",
                            feature.as_str().expect("validated feature"),
                        ));
                    }
                }
                // A member feature value `alias/feature` or `alias?/feature`
                // requests the dependency's feature only while that member
                // feature is enabled (#9051). `dep:alias` requests none.
                for value in manifest
                    .get("features")
                    .and_then(toml::Value::as_table)
                    .into_iter()
                    .flat_map(|table| table.values())
                    .flat_map(|values| values.as_array().expect("validated member features"))
                {
                    let value = value.as_str().expect("validated member feature");
                    if let Some((dependency, feature)) = value.split_once('/')
                        && dependency.trim_end_matches('?') == alias
                    {
                        provenance.push(entry("cargo.conditional_requested_feature", feature));
                    }
                }
                let mut row = ResolvedDependency {
                    id: identity(
                        "declared",
                        &[
                            &display(&path),
                            kind_label(kind),
                            target.unwrap_or(""),
                            alias,
                        ],
                    ),
                    evidence: activation(package, None),
                    provenance,
                    artifacts: Vec::new(),
                    scope: match kind {
                        RustCargoDependencyKind::Normal => DependencyScope::Compile,
                        RustCargoDependencyKind::Development => DependencyScope::Test,
                        RustCargoDependencyKind::Build => DependencyScope::Unknown,
                    },
                    declared_by: Some(owner.id().to_string()),
                };
                if failed_workspace {
                    row.provenance
                        .push(entry("cargo.workspace_incomplete", "true"));
                }
                if inherited && effective.is_none() {
                    // The alias is known, but the inherited package identity
                    // is not. Do not turn the alias into a package identity.
                    row.evidence.package = None;
                }
                let association = associate(
                    root,
                    directory,
                    manifest,
                    alias,
                    raw,
                    value,
                    base,
                    package,
                    version_requirement
                        .as_ref()
                        .ok()
                        .and_then(|value| value.as_ref()),
                    !failed_workspace && effective.is_some() && version_requirement.is_ok(),
                    workspace
                        .as_deref()
                        .filter(|_| membership && !failed_workspace),
                    &manifests,
                    &locks,
                    configuration,
                    &mut row.provenance,
                );
                if association != "exact" {
                    diagnostics.push(diagnostic("rust.lockfile.unresolved_association", Some(&path), format!("{alias}: declaration-to-lock association is {association}; activation remains unresolved")));
                }
                row.provenance
                    .push(entry("cargo.lock_association", association));
                if !push_row(
                    &mut rows,
                    &mut retained_bytes,
                    row,
                    limits,
                    &path,
                    &mut diagnostics,
                ) {
                    break;
                }
                declaration_count += 1;
            }
        }
        if declaration_count == 0
            && workspace
                .as_ref()
                .is_some_and(|workspace| !locks.contains_key(workspace))
        {
            diagnostics.push(diagnostic(
                "rust.lockfile.missing",
                Some(&path),
                "member has no selected lockfile",
            ));
        }
    }
    let mut lock_directories = locks.keys().collect::<Vec<_>>();
    lock_directories.sort();
    for directory in lock_directories {
        let lock = &locks[directory];
        let path = directory.join("Cargo.lock");
        let snapshot = sources[&path];
        let spans = &documents[&path];
        let mut seen = HashSet::default();
        for (index, package) in lock.packages.iter().enumerate() {
            if rows.len() >= limits.max_dependencies {
                // Recorded reads: a row count over the selected Cargo snapshots, which the read
                // ledger records, and the acquired Cargo configuration, whose external reads
                // are recorded and refuse when incomplete; the limits are compared by carry.
                diagnostics.push(recorded_reads_diagnostic(
                    "limit.dependencies",
                    Some(&path),
                    format!(
                        "Cargo evidence row limit {} exceeded",
                        limits.max_dependencies
                    ),
                ));
                break;
            }
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                cancelled = true;
                break;
            }
            let id = lock_identity(&path, package);
            let mut provenance = vec![
                entry("evidence.kind", "locked"),
                entry("cargo.lockfile_version", lock.version),
                entry("cargo.activation", "unresolved"),
            ];
            source_provenance(
                &mut provenance,
                &path,
                snapshot,
                spans
                    .get("package")
                    .and_then(toml_edit::Item::as_array_of_tables)
                    .and_then(|tables| tables.get(index))
                    .and_then(toml_edit::Table::span),
            );
            if let Some(source) = &package.source {
                provenance.push(entry("cargo.source", source));
                if let Some((_, revision)) = source
                    .strip_prefix("git+")
                    .and_then(|value| value.rsplit_once('#'))
                {
                    provenance.push(entry("cargo.git_revision", revision));
                }
            } else {
                provenance.push(entry("cargo.source_kind", "path_unspecified"));
            }
            if let Some(checksum) = &package.checksum {
                provenance.push(entry("cargo.checksum", checksum));
            }
            for dependency in &package.dependencies {
                provenance.push(entry("cargo.lock_dependency", dependency));
            }
            if !seen.insert(id.clone()) {
                diagnostics.push(diagnostic(
                    "rust.lockfile.duplicate_identity",
                    Some(&path),
                    format!(
                        "duplicate exact lock instance {} {} {:?}",
                        package.name, package.version, package.source
                    ),
                ));
            }
            let row = ResolvedDependency {
                id,
                evidence: activation(
                    &package.name,
                    Some(Version::parse(&package.version).expect("validated locked version")),
                ),
                provenance,
                artifacts: Vec::new(),
                scope: DependencyScope::Unknown,
                declared_by: None,
            };
            if !push_row(
                &mut rows,
                &mut retained_bytes,
                row,
                limits,
                &path,
                &mut diagnostics,
            ) {
                break;
            }
        }
    }
    if configuration.source_effect(Path::new("")) != RustCargoConfigSourceEffect::Preserves {
        diagnostics.push(diagnostic(
            "rust.configuration.unresolved",
            None,
            "Cargo configuration can redirect sources or contains unclassified settings",
        ));
    }
    if cancelled {
        diagnostics.push(diagnostic(
            "rust.evidence.cancelled",
            None,
            "Cargo file projection cancelled",
        ));
    }
    for row in &mut rows {
        row.provenance
            .sort_by(|left, right| (&left.key, &left.value).cmp(&(&right.key, &right.value)));
        row.provenance.dedup();
    }
    rows.sort_by(|left, right| left.id.cmp(&right.id));
    let (entries, suppressed) = diagnostics.finish();
    let mut outcome = DependencyDiscoveryOutcome::complete(rows);
    outcome.profile.metadata_inputs_considered = inputs;
    outcome.complete = entries.is_empty() && suppressed.errors == 0 && !cancelled;
    outcome.cancelled = cancelled;
    outcome.diagnostics = entries;
    outcome.suppressed_diagnostics = suppressed;
    outcome
}

fn display(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
fn identity(kind: &str, values: &[&str]) -> String {
    let mut hash = CanonicalHasher::new(b"bifrost.cargo.file_evidence.v1");
    hash.field("kind", kind.as_bytes());
    for value in values {
        hash.value(value.as_bytes());
    }
    lower_hex_string(&hash.finish())
}
fn lock_identity(path: &Path, package: &CargoLockPackage) -> String {
    identity(
        "locked",
        &[
            &display(path),
            &package.name,
            &package.version,
            package.source.as_deref().unwrap_or(""),
        ],
    )
}
fn activation(package: &str, version: Option<Version>) -> SemanticModelActivationEvidence {
    SemanticModelActivationEvidence {
        authored_block: None,
        language: "rust".to_owned(),
        ecosystem: "cargo".to_owned(),
        package: Some(CatalogCoordinate {
            name: package.to_owned(),
            version,
        }),
        module: None,
        toolchain: None,
        target: None,
        configuration: None,
        production_input_digest: None,
        verified_raw_artifacts: Vec::new(),
    }
}
fn kind_label(kind: RustCargoDependencyKind) -> &'static str {
    match kind {
        RustCargoDependencyKind::Normal => "normal",
        RustCargoDependencyKind::Development => "dev",
        RustCargoDependencyKind::Build => "build",
    }
}
fn kind_table(kind: RustCargoDependencyKind) -> &'static str {
    match kind {
        RustCargoDependencyKind::Normal => "dependencies",
        RustCargoDependencyKind::Development => "dev-dependencies",
        RustCargoDependencyKind::Build => "build-dependencies",
    }
}
pub(crate) fn member_entity(directory: &Path) -> Option<TopologyEntity> {
    TopologyEntity::project(
        TopologyBuildSystem::Cargo,
        None,
        "",
        TopologyEntityAttributes {
            kind: TopologyEntityKind::BuildProject,
            name: format!("cargo:{}", display(&directory.join("Cargo.toml"))),
            owner_id: None,
            root: Some(directory.to_path_buf()),
            provenance: vec![TopologyProvenance::new(
                directory.join("Cargo.toml"),
                TopologyProvenanceKind::ProjectDeclaration,
            )],
            completeness: TopologyCompleteness::Complete,
        },
    )
}

fn source_provenance(
    provenance: &mut Vec<DependencyProvenance>,
    path: &Path,
    snapshot: &ProjectSourceSnapshot,
    span: Option<std::ops::Range<usize>>,
) {
    provenance.push(entry("evidence.file", display(path)));
    provenance.push(entry("evidence.snapshot_oid", snapshot.oid()));
    provenance.push(entry("evidence.configuration_selection", "unresolved"));
    if let Some(span) = span {
        provenance.push(entry("evidence.start_byte", span.start));
        provenance.push(entry("evidence.end_byte", span.end));
    }
}
fn declaration_span(
    document: &ImDocument<&str>,
    kind: RustCargoDependencyKind,
    target: Option<&str>,
    alias: &str,
) -> Option<std::ops::Range<usize>> {
    let table = match target {
        Some(target) => document.get("target")?.get(target)?,
        None => document.as_item(),
    };
    let dependencies = table.get(kind_table(kind))?;
    let value = dependencies.get(alias)?;
    let key = dependencies.as_table_like()?.key(alias)?.span()?;
    Some(key.start..value.span().map_or(key.end, |range| range.end))
}
fn push_row(
    rows: &mut Vec<ResolvedDependency>,
    retained_bytes: &mut u64,
    row: ResolvedDependency,
    limits: &DependencyPackLimits,
    path: &Path,
    diagnostics: &mut BoundedDependencyDiagnostics,
) -> bool {
    let retained = retained_bytes
        .saturating_add(row.id.len() as u64)
        .saturating_add(row.provenance.iter().fold(0_u64, |total, entry| {
            total
                .saturating_add(entry.key.len() as u64)
                .saturating_add(entry.value.len() as u64)
        }));
    if retained > limits.max_total_artifact_bytes {
        diagnostics.push(diagnostic(
            "limit.retained_evidence_bytes",
            Some(path),
            "Cargo evidence output exceeds its retained byte budget",
        ));
        return false;
    }
    if rows.len() >= limits.max_dependencies {
        // Recorded reads: a row count over the selected Cargo snapshots, which the read
        // ledger records, and the acquired Cargo configuration, whose external reads
        // are recorded and refuse when incomplete; the limits are compared by carry.
        diagnostics.push(recorded_reads_diagnostic(
            "limit.dependencies",
            Some(path),
            format!(
                "Cargo evidence row limit {} exceeded",
                limits.max_dependencies
            ),
        ));
        false
    } else {
        *retained_bytes = retained;
        rows.push(row);
        true
    }
}

fn validate_dependency(value: &toml::Value, inherited: bool) -> Result<(), String> {
    if value.as_str().is_some() {
        return Ok(());
    }
    let table = value
        .as_table()
        .ok_or("dependency must be a version string or table")?;
    for key in [
        "package",
        "version",
        "path",
        "git",
        "registry",
        "registry-index",
        "branch",
        "tag",
        "rev",
    ] {
        if table.get(key).is_some_and(|value| value.as_str().is_none()) {
            return Err(format!("dependency {key} must be a string"));
        }
        if inherited && table.contains_key(key) {
            return Err(format!(
                "workspace-inherited dependency cannot override {key}"
            ));
        }
    }
    for key in [
        "workspace",
        "optional",
        "default-features",
        "default_features",
    ] {
        if table
            .get(key)
            .is_some_and(|value| value.as_bool().is_none())
        {
            return Err(format!("dependency {key} must be a boolean"));
        }
    }
    if let Some(features) = table.get("features") {
        string_array(features)?;
    }
    if !inherited
        && !["version", "path", "git"]
            .iter()
            .any(|key| table.contains_key(*key))
    {
        return Err("dependency has no version, path, git, or workspace requirement".to_owned());
    }
    if (table.contains_key("git")
        && ["path", "registry", "registry-index"]
            .iter()
            .any(|key| table.contains_key(*key)))
        || (table.contains_key("registry") && table.contains_key("registry-index"))
    {
        return Err("dependency has conflicting source selectors".to_owned());
    }
    if ["branch", "tag", "rev"]
        .iter()
        .filter(|key| table.contains_key(**key))
        .count()
        > 1
    {
        return Err("git dependency has conflicting revision selectors".to_owned());
    }
    if ["branch", "tag", "rev"]
        .iter()
        .any(|key| table.contains_key(*key))
        && !table.contains_key("git")
    {
        return Err("revision selector requires a git source".to_owned());
    }
    if table.get("workspace").and_then(toml::Value::as_bool) == Some(false) {
        return Err("dependency workspace inheritance must be true".to_owned());
    }
    Ok(())
}
fn string_array(value: &toml::Value) -> Result<(), String> {
    if value
        .as_array()
        .is_some_and(|values| values.iter().all(|value| value.as_str().is_some()))
    {
        Ok(())
    } else {
        Err("expected an array of strings".to_owned())
    }
}
fn validate_manifest(manifest: &RustCargoManifestDocument) -> Result<(), String> {
    for key in [
        "package",
        "workspace",
        "features",
        "target",
        "patch",
        "replace",
    ] {
        if manifest
            .get(key)
            .is_some_and(|value| value.as_table().is_none())
        {
            return Err(format!("{key} must be a table"));
        }
    }
    if manifest.get("package").is_some() && manifest.package_name().is_none_or(str::is_empty) {
        return Err("package.name must be a nonempty string".to_owned());
    }
    if let Some(package) = manifest.get("package") {
        if let Some(version) = package.get("version") {
            if let Some(version) = version.as_str() {
                Version::parse(version)
                    .map_err(|error| format!("invalid package version: {error}"))?;
            } else if version.get("workspace").and_then(toml::Value::as_bool) != Some(true) {
                return Err(
                    "package.version must be a version string or workspace inheritance".to_owned(),
                );
            }
        }
        if package
            .get("workspace")
            .is_some_and(|workspace| workspace.as_str().is_none())
        {
            return Err("package.workspace must be a string".to_owned());
        }
    }
    if let Some(version) = manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("version"))
    {
        Version::parse(
            version
                .as_str()
                .ok_or("workspace.package.version must be a string")?,
        )
        .map_err(|error| format!("invalid workspace package version: {error}"))?;
    }
    let mut containers = Vec::new();
    for (target, container) in manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
    {
        if container.as_table().is_none() {
            return Err(format!("target {target} must be a table"));
        }
        containers.push(Some(container));
    }
    manifest.validate_workspace_dependencies()?;
    for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let all = std::iter::once(manifest.get(table)).chain(
            containers
                .iter()
                .map(|container| container.and_then(|container| container.get(table))),
        );
        for value in all.flatten() {
            let entries = value
                .as_table()
                .ok_or_else(|| format!("{table} must be a table"))?;
            for (alias, dependency) in entries {
                let inherited =
                    dependency.get("workspace").and_then(toml::Value::as_bool) == Some(true);
                validate_dependency(dependency, inherited)
                    .map_err(|error| format!("{table}.{alias}: {error}"))?;
            }
        }
    }
    for key in ["members", "exclude", "default-members"] {
        if let Some(value) = manifest
            .get("workspace")
            .and_then(|workspace| workspace.get(key))
        {
            string_array(value)?;
        }
    }
    for (_, features) in manifest
        .get("features")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
    {
        string_array(features)?;
    }
    Ok(())
}

/// Match the structured workspace list against selected manifest directories.
/// No disk glob expansion or path-prefix ownership fallback is used.
fn explicit_member(
    root: &Path,
    workspace: &Path,
    directory: &Path,
    manifests: &HashMap<PathBuf, RustCargoManifestDocument>,
) -> bool {
    let Some(workspace_manifest) = manifests.get(workspace) else {
        return false;
    };
    let Some(table) = workspace_manifest.get("workspace") else {
        return false;
    };
    let matches = |key: &str, candidate: &Path| {
        candidate.strip_prefix(workspace).is_ok_and(|relative| {
            table
                .get(key)
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
                .any(|pattern| {
                    glob::Pattern::new(pattern).is_ok_and(|pattern| pattern.matches_path(relative))
                })
        })
    };
    if matches("exclude", directory) {
        return false;
    }
    let mut known = HashSet::default();
    let mut pending = Vec::new();
    for (candidate, manifest) in manifests {
        let explicit_workspace = manifest
            .get("package")
            .and_then(|package| package.get("workspace"))
            .and_then(toml::Value::as_str)
            .is_some_and(|path| {
                cargo_selected_path(root, candidate, Path::new(path)).as_deref() == Some(workspace)
            });
        if cargo_selected_workspace_directory(root, candidate, manifest, manifests).as_deref()
            == Some(workspace)
            && !matches("exclude", candidate)
            && (candidate == workspace || matches("members", candidate) || explicit_workspace)
        {
            known.insert(candidate.clone());
            pending.push(candidate.clone());
        }
    }
    // Cargo automatically includes in-workspace path dependencies of members.
    // Follow only those structured declarations, never a directory prefix.
    while let Some(member) = pending.pop() {
        let Some(manifest) = manifests.get(&member) else {
            continue;
        };
        for (_, _, dependencies) in cargo_dependency_tables_with_kind(manifest) {
            for (alias, value) in dependencies {
                let Some((value, base)) =
                    cargo_dependency_value(root, &member, manifest, alias, value, manifests)
                else {
                    continue;
                };
                if brokk_bifrost_rust::cargo_routes::cargo_dependency_path_base_unknown(value) {
                    continue;
                }
                let Some(path) = value.get("path").and_then(toml::Value::as_str) else {
                    continue;
                };
                let Some(candidate) = cargo_selected_path(root, &base, Path::new(path)) else {
                    continue;
                };
                if candidate.starts_with(workspace)
                    && manifests.get(&candidate).is_some_and(|manifest| {
                        cargo_selected_workspace_directory(root, &candidate, manifest, manifests)
                            .as_deref()
                            == Some(workspace)
                    })
                    && !matches("exclude", &candidate)
                    && known.insert(candidate.clone())
                {
                    pending.push(candidate);
                }
            }
        }
    }
    known.contains(directory)
}

fn validate_members(
    directory: &Path,
    manifest: &RustCargoManifestDocument,
    manifests: &HashMap<PathBuf, RustCargoManifestDocument>,
    diagnostics: &mut BoundedDependencyDiagnostics,
) {
    for member in manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
    {
        match glob::Pattern::new(member) {
            Ok(pattern)
                if manifests.keys().any(|candidate| {
                    candidate
                        .strip_prefix(directory)
                        .is_ok_and(|relative| pattern.matches_path(relative))
                }) => {}
            Ok(_) => diagnostics.push(diagnostic(
                "rust.workspace.missing_member",
                Some(&directory.join("Cargo.toml")),
                format!("workspace member {member} has no selected readable manifest"),
            )),
            Err(error) => diagnostics.push(diagnostic(
                "rust.workspace.invalid_member_pattern",
                Some(&directory.join("Cargo.toml")),
                error.to_string(),
            )),
        }
    }
}

/// Cargo lock reference grammar: name [version] [(source)]. This parses a
/// Cargo wire identity, never a Rust source path or rendered analyzer identity.
fn lock_reference_matches(
    reference: &str,
    package: &CargoLockPackage,
) -> Result<bool, &'static str> {
    let (name, version, source) = cargo_lock_reference(reference)?;
    Ok(name == package.name
        && version.is_none_or(|version| version == package.version)
        && source.is_none_or(|source| Some(source) == package.source.as_deref()))
}

/// Match an owner's recorded dependency edges against one locked package.
/// Both file evidence and the selected certificate use this exact test.
fn owner_references_lock_package<'a>(
    references: impl Iterator<Item = &'a String>,
    package: &CargoLockPackage,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<(Option<&'a str>, bool), String> {
    let mut first = None;
    let mut duplicate = false;
    for reference in references {
        check()?;
        if lock_reference_matches(reference, package).map_err(str::to_string)? {
            if first.is_some() {
                duplicate = true;
            } else {
                first = Some(reference.as_str());
            }
        }
    }
    Ok((first, duplicate))
}

/// The same local owner identity used by file evidence and selected lock
/// proofs. Multiple selected manifests with the same coordinate cannot be
/// distinguished by Cargo.lock's source-less package entry.
fn unique_local_lock_owner<'a>(
    candidates: impl Iterator<Item = &'a CargoLockPackage>,
    name: Option<&str>,
    version: Option<&str>,
    manifest_identity_unique: bool,
) -> Option<&'a CargoLockPackage> {
    let mut owners = candidates.filter(|locked| {
        Some(locked.name.as_str()) == name
            && Some(locked.version.as_str()) == version
            && locked.source.is_none()
    });
    let owner = owners.next()?;
    (manifest_identity_unique && owners.next().is_none()).then_some(owner)
}

struct SelectedCargoLock {
    oid: git2::Oid,
    lock: Option<CargoLockfile>,
    by_name: HashMap<String, Vec<usize>>,
    edges_by_name: Vec<HashMap<String, Vec<usize>>>,
}

/// Parsed by the same lock reader as file evidence and owned by one selected
/// read fence. Indexing once avoids a lockfile scan for each unit/dependency.
pub(super) struct SelectedCargoLockCatalog {
    locks: HashMap<PathBuf, SelectedCargoLock>,
    manifest_identities: HashMap<(String, String), usize>,
    #[cfg(test)]
    workspace_manifests: HashMap<PathBuf, Vec<PathBuf>>,
}

impl SelectedCargoLockCatalog {
    /// Measurement-only registry edge, independently checked against the
    /// selected declaration and the decoded owner's lock references.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn external_package(
        &self,
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        declaration: &DependencyEvidence,
        locked: &DependencyEvidence,
        source_kind: brokk_bifrost_rust::cargo_lock_identity::CargoLockSourceKind,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<Option<brokk_bifrost_rust::cargo_lock_identity::CargoLockedPackage>, String> {
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociationKey, CargoLockChecksum, CargoLockedPackage,
        };
        let condition = |name: &str| {
            declaration
                .conditions
                .iter()
                .find(|item| item.kind == name)
                .map(|item| item.value.as_str())
        };
        let Some(owner_mount) = workspace.manifests().get(&declaration.build_file) else {
            return Ok(None);
        };
        let Some(alias) = condition("cargo.alias") else {
            return Ok(None);
        };
        let facts = owner_mount
            .facts
            .dependencies
            .iter()
            .filter(|fact| {
                fact.manifest_name == alias && Some(match fact.kind {
                    brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Normal => {
                        "normal"
                    }
                    brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Development => {
                        "dev"
                    }
                    brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Build => "build",
                }) == condition("cargo.dependency_kind")
                    && fact.target_predicate.as_deref() == condition("cargo.target_condition")
            })
            .collect::<Vec<_>>();
        let [fact] = facts.as_slice() else {
            return Ok(None);
        };
        let directory = workspace.directory(&declaration.build_file)?;
        let lock_path = directory.join("Cargo.lock");
        if lock_path != locked.build_file {
            return Ok(None);
        }
        let Some(selected) = self.locks.get(&lock_path) else {
            return Ok(None);
        };
        if selected.oid.to_string() != locked.source_digest {
            return Ok(None);
        }
        let Some(lock) = &selected.lock else {
            return Ok(None);
        };
        let Some(owner_name) = owner_mount.document().package_name() else {
            return Ok(None);
        };
        let owner_dir = declaration.build_file.parent().unwrap_or(Path::new(""));
        let owner_version = cargo_package_string(
            Path::new(""),
            owner_dir,
            owner_mount.document(),
            workspace.cargo_manifests(),
            "version",
        );
        let unique = owner_version.as_ref().is_some_and(|version| {
            self.manifest_identities
                .get(&(owner_name.to_owned(), version.clone()))
                == Some(&1)
        });
        let owners = selected
            .by_name
            .get(owner_name)
            .into_iter()
            .flatten()
            .map(|index| &lock.packages[*index]);
        let Some(owner) =
            unique_local_lock_owner(owners, Some(owner_name), owner_version.as_deref(), unique)
        else {
            return Ok(None);
        };
        if owner.checksum.is_some() {
            return Ok(None);
        }
        let owner_index = selected.by_name[owner_name]
            .iter()
            .copied()
            .find(|index| std::ptr::eq(&lock.packages[*index], owner))
            .expect("indexed owner");
        let mut candidates = Vec::new();
        for index in selected.by_name.get(&locked.package).into_iter().flatten() {
            check()?;
            let package = &lock.packages[*index];
            if Some(&package.version) != locked.exact_version.as_ref()
                || package.source != locked.source
            {
                continue;
            }
            let references = selected.edges_by_name[owner_index]
                .get(&locked.package)
                .into_iter()
                .flatten()
                .map(|index| &owner.dependencies[*index]);
            let (reference, duplicate) = owner_references_lock_package(references, package, check)?;
            if duplicate {
                return Ok(None);
            }
            if let Some(reference) = reference {
                candidates.push((reference, package));
            }
        }
        let [(reference, package)] = candidates.as_slice() else {
            return Ok(None);
        };
        let checksum = match &package.checksum {
            None => CargoLockChecksum::Missing,
            Some(value)
                if value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                CargoLockChecksum::Sha256(value.clone())
            }
            Some(value) => CargoLockChecksum::Malformed(value.clone()),
        };
        Ok(Some(CargoLockedPackage {
            key: CargoLockAssociationKey {
                owner_manifest: declaration.build_file.clone(),
                owner_manifest_oid: owner_mount.content_oid,
                dependency_key: fact.manifest_name.clone(),
                dependency_kind: fact.kind,
                target_predicate: fact.target_predicate.clone(),
            },
            lock_path,
            lock_oid: selected.oid,
            dependency_reference: (*reference).to_owned(),
            name: package.name.clone(),
            version: package.version.clone(),
            source_kind,
            source: package.source.clone(),
            checksum,
        }))
    }

    pub(super) fn from_selected_inputs(
        inputs: &[(String, String, Vec<u8>)],
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        failures: &brokk_bifrost_rust::selected_context::RustSelectedWorkspaceFailures,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<Self, String> {
        let mut locks = HashMap::default();
        #[cfg(not(test))]
        let _ = failures;
        for (path, oid, bytes) in inputs {
            if Path::new(path)
                .file_name()
                .is_none_or(|name| name != "Cargo.lock")
            {
                continue;
            }
            check()?;
            let lock = std::str::from_utf8(bytes)
                .ok()
                .and_then(|source| decode_cargo_lockfile(source, Path::new(path)).ok());
            let mut by_name: HashMap<String, Vec<usize>> = HashMap::default();
            let mut edges_by_name = Vec::new();
            if let Some(lock) = &lock {
                for (index, package) in lock.packages.iter().enumerate() {
                    check()?;
                    by_name.entry(package.name.clone()).or_default().push(index);
                    let mut edges: HashMap<String, Vec<usize>> = HashMap::default();
                    for (ordinal, reference) in package.dependencies.iter().enumerate() {
                        check()?;
                        let (name, _, _) =
                            cargo_lock_reference(reference).map_err(str::to_string)?;
                        edges.entry(name.to_owned()).or_default().push(ordinal);
                    }
                    edges_by_name.push(edges);
                }
            }
            locks.insert(
                PathBuf::from(path),
                SelectedCargoLock {
                    oid: git2::Oid::from_str(oid).map_err(|e| e.to_string())?,
                    lock,
                    by_name,
                    edges_by_name,
                },
            );
        }
        let mut manifest_identities = HashMap::default();
        #[cfg(test)]
        let mut workspace_manifests: HashMap<PathBuf, Vec<PathBuf>> = HashMap::default();
        for (path, mount) in workspace.manifests() {
            check()?;
            if let Some(package) = &mount.facts.package {
                let directory = path.parent().unwrap_or(Path::new(""));
                if let Some(version) = cargo_package_string(
                    Path::new(""),
                    directory,
                    mount.document(),
                    workspace.cargo_manifests(),
                    "version",
                ) {
                    *manifest_identities
                        .entry((package.package_name.clone(), version))
                        .or_insert(0) += 1;
                }
                #[cfg(test)]
                match workspace.directory(path) {
                    Ok(owner) => workspace_manifests
                        .entry(owner)
                        .or_default()
                        .push(path.clone()),
                    Err(_) if failures.affects_manifest(path) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(Self {
            locks,
            manifest_identities,
            #[cfg(test)]
            workspace_manifests,
        })
    }

    #[cfg(test)]
    pub(super) fn associations_for_workspace(
        &self,
        directory: &Path,
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        configuration: &RustCargoConfiguration,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociations, String> {
        let paths = self
            .workspace_manifests
            .get(directory)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let failures = workspace.workspace_failures(configuration, &BTreeSet::new(), check)?;
        self.associations_for_build_root(
            directory,
            paths,
            workspace,
            configuration,
            &failures,
            check,
        )
    }

    #[cfg(test)]
    pub(super) fn associations_for_build_root(
        &self,
        directory: &Path,
        paths: &[PathBuf],
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        configuration: &RustCargoConfiguration,
        failures: &brokk_bifrost_rust::selected_context::RustSelectedWorkspaceFailures,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociations, String> {
        use brokk_bifrost_rust::selected_context::ReachingClosureFailure;
        let invocation_unavailable = matches!(
            workspace.validate_invocation(
                directory,
                configuration,
                failures,
                &mut |_| false,
                check
            ),
            Err(ReachingClosureFailure::InvalidWorkspace(_)
                | ReachingClosureFailure::WorkspaceUncertain(_))
        );
        check()?;
        self.associations_for_build_root_inner(
            directory,
            paths,
            workspace,
            configuration,
            invocation_unavailable,
            check,
        )
    }

    /// Use the reaching set already validated for this same root and configuration.
    pub(super) fn associations_for_validated_build_root(
        &self,
        directory: &Path,
        paths: &[PathBuf],
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        configuration: &RustCargoConfiguration,
        _failures: &brokk_bifrost_rust::selected_context::RustSelectedWorkspaceFailures,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociations, String> {
        self.associations_for_build_root_inner(
            directory,
            paths,
            workspace,
            configuration,
            false,
            check,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn associations_for_build_root_inner(
        &self,
        directory: &Path,
        paths: &[PathBuf],
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        configuration: &RustCargoConfiguration,
        invocation_unavailable: bool,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociations, String> {
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociation, CargoLockAssociationKey,
        };
        let mut result = brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociations::new();
        for path in paths {
            check()?;
            let mount = &workspace.manifests()[path];
            let manifest_directory = path.parent().unwrap_or(Path::new(""));
            for fact in mount.facts.dependencies.iter() {
                check()?;
                let key = CargoLockAssociationKey {
                    owner_manifest: path.clone(),
                    owner_manifest_oid: mount.content_oid,
                    dependency_key: fact.manifest_name.clone(),
                    dependency_kind: fact.kind,
                    target_predicate: fact.target_predicate.clone(),
                };
                if invocation_unavailable {
                    result.insert(key, CargoLockAssociation::SourceOrVersionMismatch);
                    continue;
                }
                let raw = fact.source_value(mount.document());
                let effective = cargo_dependency_value(
                    Path::new(""),
                    manifest_directory,
                    mount.document(),
                    &fact.manifest_name,
                    raw,
                    workspace.cargo_manifests(),
                );
                let Some((value, _)) = effective else {
                    result.insert(key, CargoLockAssociation::SourceOrVersionMismatch);
                    continue;
                };
                if value.get("path").is_some()
                    || value.get("package").and_then(toml::Value::as_str).is_some()
                {
                    continue;
                }
                let candidate =
                    brokk_bifrost_rust::cargo_routes::cargo_dependency_directory_for_build_root(
                        Path::new(""),
                        manifest_directory,
                        mount.document(),
                        &fact.manifest_name,
                        raw,
                        workspace.cargo_manifests(),
                        configuration,
                        Some(directory),
                        &mut brokk_bifrost_rust::selected_context::normalize_selected_path,
                    );
                let Some(candidate) = candidate else {
                    continue;
                };
                let proof = self.local_patch_association(
                    directory,
                    workspace,
                    key.clone(),
                    value,
                    &candidate,
                    check,
                )?;
                result.insert(key, proof);
            }
        }
        Ok(result)
    }

    fn local_patch_association(
        &self,
        workspace_directory: &Path,
        workspace: &brokk_bifrost_rust::selected_context::RustTargetConfigurationWorkspace,
        key: brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociationKey,
        value: &toml::Value,
        candidate_directory: &Path,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<brokk_bifrost_rust::cargo_lock_identity::CargoLockAssociation, String> {
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLocalPatchEvidence, CargoLockAssociation as A, CargoLockChecksum,
            CargoLockSourceKind, CargoLockedPackage,
        };
        let lock_path = workspace_directory.join("Cargo.lock");
        let Some(selected) = self.locks.get(&lock_path) else {
            return Ok(A::MissingLockfile);
        };
        let Some(lock) = &selected.lock else {
            return Ok(A::InvalidLockfile);
        };
        let owner_mount = &workspace.manifests()[&key.owner_manifest];
        let owner_dir = key.owner_manifest.parent().unwrap_or(Path::new(""));
        let Some(owner_name) = owner_mount.document().package_name() else {
            return Ok(A::MissingOwner);
        };
        let owner_version = cargo_package_string(
            Path::new(""),
            owner_dir,
            owner_mount.document(),
            workspace.cargo_manifests(),
            "version",
        );
        let unique_owner = owner_version.as_ref().is_some_and(|version| {
            self.manifest_identities
                .get(&(owner_name.to_string(), version.clone()))
                == Some(&1)
        });
        let owners = selected
            .by_name
            .get(owner_name)
            .into_iter()
            .flatten()
            .map(|index| &lock.packages[*index]);
        let Some(owner) = unique_local_lock_owner(
            owners,
            Some(owner_name),
            owner_version.as_deref(),
            unique_owner,
        ) else {
            return Ok(A::AmbiguousOwner);
        };
        if owner.checksum.is_some() {
            return Ok(A::UnexpectedChecksum);
        }
        let owner_index = selected
            .by_name
            .get(owner_name)
            .into_iter()
            .flatten()
            .copied()
            .find(|index| std::ptr::eq(&lock.packages[*index], owner))
            .expect("selected owner belongs to the indexed lock");
        let package_name = value
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(&key.dependency_key);
        let mut candidates = Vec::new();
        for index in selected.by_name.get(package_name).into_iter().flatten() {
            check()?;
            let package = &lock.packages[*index];
            let references = selected.edges_by_name[owner_index]
                .get(package_name)
                .into_iter()
                .flatten()
                .map(|index| &owner.dependencies[*index]);
            let (reference, duplicate) = owner_references_lock_package(references, package, check)?;
            if duplicate {
                return Ok(A::ConditionalAmbiguity);
            }
            if let Some(reference) = reference {
                candidates.push((reference, package));
            }
        }
        let (reference, package) = match candidates.as_slice() {
            [] => return Ok(A::MissingEdge),
            [candidate] => *candidate,
            _ => return Ok(A::ConditionalAmbiguity),
        };
        let Some(candidate) = workspace.cargo_manifests().get(candidate_directory) else {
            return Ok(A::SourceOrVersionMismatch);
        };
        let selected_manifest = candidate_directory.join("Cargo.toml");
        let Some(candidate_mount) = workspace.manifests().get(&selected_manifest) else {
            return Ok(A::SourceOrVersionMismatch);
        };
        let version = cargo_package_string(
            Path::new(""),
            candidate_directory,
            candidate,
            workspace.cargo_manifests(),
            "version",
        );
        let requirement = value
            .as_str()
            .or_else(|| value.get("version").and_then(toml::Value::as_str))
            .map(VersionReq::parse)
            .transpose();
        let Ok(requirement) = requirement else {
            return Ok(A::SourceOrVersionMismatch);
        };
        if candidate.package_name() != Some(package_name)
            || package.source.is_some()
            || version.as_deref() != Some(package.version.as_str())
            || !version.as_ref().is_some_and(|v| {
                self.manifest_identities
                    .get(&(package_name.to_string(), v.clone()))
                    == Some(&1)
            })
            || requirement.is_some_and(|requirement| {
                Version::parse(&package.version)
                    .ok()
                    .is_none_or(|version| !requirement.matches(&version))
            })
        {
            return Ok(A::SourceOrVersionMismatch);
        }
        let checksum = match &package.checksum {
            None => CargoLockChecksum::Missing,
            Some(value)
                if value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
            {
                CargoLockChecksum::Sha256(value.clone())
            }
            Some(value) => CargoLockChecksum::Malformed(value.clone()),
        };
        match &checksum {
            CargoLockChecksum::Missing => {}
            CargoLockChecksum::Malformed(_) => return Ok(A::MalformedChecksum),
            CargoLockChecksum::Sha256(_) => return Ok(A::UnexpectedChecksum),
        }
        Ok(A::LocalPatch {
            package: Box::new(CargoLockedPackage {
                key,
                lock_path,
                lock_oid: selected.oid,
                dependency_reference: reference.to_string(),
                name: package.name.clone(),
                version: package.version.clone(),
                source_kind: CargoLockSourceKind::Path,
                source: package.source.clone(),
                checksum,
            }),
            evidence: CargoLocalPatchEvidence {
                manifest: selected_manifest,
                manifest_oid: candidate_mount.content_oid,
            },
        })
    }
}

pub use brokk_bifrost_rust::ecosystem::CARGO_LOCK_ASSOCIATIONS;

#[allow(clippy::too_many_arguments)]
fn associate(
    root: &Path,
    directory: &Path,
    manifest: &RustCargoManifestDocument,
    alias: &str,
    raw: &toml::Value,
    value: &toml::Value,
    base: &Path,
    package: &str,
    requirement: Option<&VersionReq>,
    declaration_known: bool,
    workspace: Option<&Path>,
    manifests: &HashMap<PathBuf, RustCargoManifestDocument>,
    locks: &HashMap<PathBuf, CargoLockfile>,
    configuration: &RustCargoConfiguration,
    provenance: &mut Vec<DependencyProvenance>,
) -> &'static str {
    let Some(workspace) = workspace else {
        provenance.push(entry("cargo.lock_reason", "unresolved_member_ownership"));
        return "unresolved";
    };
    let lock_path = workspace.join("Cargo.lock");
    let Some(lock) = locks.get(workspace) else {
        provenance.push(entry("cargo.lock_reason", "missing_lockfile"));
        return "unresolved";
    };
    let member_version = cargo_package_string(root, directory, manifest, manifests, "version");
    let member_identity_unique = manifests
        .iter()
        .filter(|(candidate_directory, candidate)| {
            candidate.package_name() == manifest.package_name()
                && cargo_package_string(root, candidate_directory, candidate, manifests, "version")
                    == member_version
        })
        .count()
        == 1;
    let owner = match unique_local_lock_owner(
        lock.packages.iter(),
        manifest.package_name(),
        member_version.as_deref(),
        member_identity_unique,
    ) {
        Some(owner) => owner,
        None => {
            provenance.push(entry(
                "cargo.lock_reason",
                "missing_or_ambiguous_member_lock_identity",
            ));
            return "unresolved";
        }
    };
    // Source-changing config is refused by the classifier below. This path
    // candidate therefore follows manifests without applying config patches.
    let selected_path = cargo_dependency_directory_with(
        root,
        directory,
        manifest,
        alias,
        raw,
        manifests,
        &RustCargoConfiguration::default(),
        &mut |base, path| cargo_selected_path(root, base, path),
    );
    let local_version = selected_path.as_ref().and_then(|directory| {
        manifests
            .get(directory)
            .filter(|manifest| manifest.package_name() == Some(package))
            .and_then(|manifest| {
                cargo_package_string(root, directory, manifest, manifests, "version")
            })
    });
    if let Some(selected_path) = &selected_path {
        provenance.push(entry(
            "cargo.path_candidate",
            display(&selected_path.join("Cargo.toml")),
        ));
    }
    let local_identity_unique = local_version.as_ref().is_none_or(|version| {
        manifests
            .iter()
            .filter(|(directory, manifest)| {
                manifest.package_name() == Some(package)
                    && cargo_package_string(root, directory, manifest, manifests, "version")
                        .as_ref()
                        == Some(version)
            })
            .count()
            == 1
    });
    let patches = manifests
        .get(workspace)
        .and_then(|manifest| manifest.get("patch"))
        .and_then(toml::Value::as_table);
    // The route helper proves only supported local patches. A git patch,
    // alternate registry, replacement, or conflicting patch remains explicit.
    let patch_present = patches.is_some_and(|sources| {
        sources.values().any(|source| {
            source.as_table().is_none_or(|table| {
                table.iter().any(|(name, patch)| {
                    patch.as_table().is_none()
                        || patch.get("package").is_some_and(|value| !value.is_str())
                        || patch
                            .get("package")
                            .and_then(toml::Value::as_str)
                            .unwrap_or(name)
                            == package
                })
            })
        })
    });
    let replacement_present = manifests
        .get(workspace)
        .is_some_and(|manifest| manifest.get("replace").is_some());
    let mut source_known = declaration_known
        && local_identity_unique
        && !replacement_present
        && configuration.source_effect(workspace) == RustCargoConfigSourceEffect::Preserves;
    if patch_present && local_version.is_none() {
        source_known = false;
        provenance.push(entry("cargo.lock_reason", "unsupported_or_ambiguous_patch"));
    }
    if replacement_present {
        provenance.push(entry("cargo.lock_reason", "unsupported_replacement"));
    }
    if configuration.source_effect(workspace) != RustCargoConfigSourceEffect::Preserves {
        provenance.push(entry("cargo.lock_reason", "unresolved_cargo_configuration"));
    }
    if value.get("path").is_some() && local_version.is_none() {
        source_known = false;
        provenance.push(entry("cargo.lock_reason", "missing_path_manifest"));
    }
    if let Some(registry) = value.get("registry").and_then(toml::Value::as_str)
        && registry != "crates-io"
    {
        source_known = false;
        provenance.push(entry("cargo.lock_reason", "unresolved_registry_name"));
    }
    if value.get("registry-index").is_some() {
        source_known = false;
        provenance.push(entry("cargo.lock_reason", "unsupported_registry_index"));
    }
    let git = value.get("git").and_then(toml::Value::as_str);
    let source_matches = |locked: &CargoLockPackage| {
        if let Some(version) = &local_version {
            return locked.source.is_none() && &locked.version == version;
        }
        if let Some(git) = git {
            let Some(source) = locked
                .source
                .as_deref()
                .and_then(|source| source.strip_prefix("git+"))
            else {
                return false;
            };
            let Some((source, revision)) = source.rsplit_once('#') else {
                return false;
            };
            if revision.is_empty() {
                return false;
            }
            let (repository, selector) = source
                .split_once('?')
                .map_or((source, None), |(repository, selector)| {
                    (repository, Some(selector))
                });
            if repository != git {
                return false;
            }
            let wanted = ["branch", "tag", "rev"].iter().find_map(|key| {
                value
                    .get(*key)
                    .and_then(toml::Value::as_str)
                    .map(|setting| format!("{key}={setting}"))
            });
            return selector == wanted.as_deref();
        }
        locked.source.as_deref() == Some(CRATES_IO)
    };
    let mut candidates = Vec::new();
    let mut malformed_reference = false;
    for locked in &lock.packages {
        if locked.name != package
            || requirement.is_some_and(|requirement| {
                !requirement
                    .matches(&Version::parse(&locked.version).expect("validated lock version"))
            })
        {
            continue;
        }
        let referenced = match owner_references_lock_package(
            owner.dependencies.iter(),
            locked,
            &mut || Ok(()),
        ) {
            Ok((reference, _)) => reference.is_some(),
            Err(_) => {
                malformed_reference = true;
                false
            }
        };
        if referenced && (!source_known || source_matches(locked)) {
            candidates.push(locked);
        }
    }
    if malformed_reference {
        source_known = false;
        provenance.push(entry(
            "cargo.lock_reason",
            "malformed_lock_dependency_reference",
        ));
    }
    for locked in &candidates {
        provenance.push(entry(
            "cargo.lock_candidate",
            lock_identity(&lock_path, locked),
        ));
    }
    // The inherited source's base is retained even if no exact path can be
    // selected. This is provenance, not an ownership heuristic.
    provenance.push(entry("cargo.source_base", display(base)));
    if !source_known {
        return if candidates.len() > 1 {
            "ambiguous"
        } else {
            "unresolved"
        };
    }
    match candidates.as_slice() {
        [_] => "exact",
        [] => "unresolved",
        _ => "ambiguous",
    }
}

/// Acquire bounded Cargo file facts through the shared #2442 contract. No
/// subprocess, artifact preparation, or query-time discovery is performed.
pub fn acquire_rust_file_dependency_evidence(
    project: &dyn Project,
    limits: &DependencyFileEvidenceLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyFileEvidence {
    let (outcome, bytes, selected, configuration) =
        acquire_cargo_discovery_rows(project, &discovery_limits(limits), cancellation);
    let mut evidence = shared_file_evidence(project.root(), outcome, bytes, limits);
    push_rust_toolchain_evidence(
        project.root(),
        &selected,
        &configuration,
        Default::default(),
        limits,
        &mut evidence,
    );
    evidence
}

/// Package activation rows for the lock instances member declarations name
/// exactly (#9056).
///
/// A lock instance is activation evidence only when a member declaration
/// associates with it exactly and its source is crates.io, so the coordinate
/// names one published package version and the declaring member owns it. Raw
/// lock rows, declared-only rows, unresolved or ambiguous associations, and
/// git, path, or alternate-registry sources activate nothing; the files-only
/// evidence surface keeps their association state. When the declarations of
/// one package may compile against more than one crates.io version, none of
/// them activates: activation is workspace-wide, so selecting one version would
/// apply its models to paths that compile against another. The possible
/// versions are every crates.io lock candidate of every declaration, not only
/// the exact ones: `mongodb = "3.2.4"` next to a renamed
/// `{ package = "mongodb", version = "3.2.5" }` leaves the first declaration
/// ambiguous between both instances, so the second's exact 3.2.5 row must not
/// activate alone (#9914). That ambiguity is reported, not dropped, as is an
/// acquisition limit that may have omitted rows.
///
/// Returns the rows, those diagnostics, and whether acquisition was cancelled.
type AmbiguousLockedPackages = Vec<(String, Vec<String>)>;

pub(super) fn cargo_lock_activation_rows_from_outcome(
    outcome: DependencyDiscoveryOutcome,
) -> (
    Vec<ResolvedDependency>,
    Vec<DependencyPackDiagnostic>,
    bool,
    AmbiguousLockedPackages,
) {
    fn value<'a>(row: &'a ResolvedDependency, key: &str) -> Option<&'a str> {
        row.provenance
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.value.as_str())
    }
    let locks = outcome
        .dependencies
        .iter()
        .filter(|row| value(row, "evidence.kind") == Some("locked"))
        .map(|row| (row.id.as_str(), row))
        .collect::<HashMap<_, _>>();
    let mut observations = Vec::new();
    for declaration in &outcome.dependencies {
        for candidate in declaration
            .provenance
            .iter()
            .filter(|entry| entry.key == "cargo.lock_candidate")
        {
            let Some(locked) = locks.get(candidate.value.as_str()) else {
                continue;
            };
            if value(locked, "cargo.source") != Some(CRATES_IO) {
                continue;
            }
            let package = locked
                .evidence
                .package
                .as_ref()
                .expect("lock rows name their package");
            let version = package
                .version
                .as_ref()
                .expect("lock rows name their version");
            // Every crates.io lock candidate counts toward the package's versions, with or without an exact association.
            observations.push((package.name.as_str(), version, None));
        }
        if value(declaration, "cargo.lock_association") != Some("exact") {
            continue;
        }
        let candidate =
            value(declaration, "cargo.lock_candidate").expect("exact association has a candidate");
        // An acquisition limit can omit the associated lock row; nothing then
        // proves the version, so nothing activates.
        let Some(locked) = locks.get(candidate) else {
            continue;
        };
        if value(locked, "cargo.source") != Some(CRATES_IO) {
            continue;
        }
        let mut provenance = locked
            .provenance
            .iter()
            .filter(|entry| entry.key != "cargo.activation")
            .cloned()
            .collect::<Vec<_>>();
        provenance.push(entry("cargo.activation", "exact_lock_association"));
        provenance.push(entry("cargo.declaration", &declaration.id));
        provenance.sort_by(|left, right| (&left.key, &left.value).cmp(&(&right.key, &right.value)));
        let package = locked
            .evidence
            .package
            .as_ref()
            .expect("lock rows name their package");
        observations.push((
            package.name.as_str(),
            package
                .version
                .as_ref()
                .expect("lock rows name their version"),
            Some(ResolvedDependency {
                id: identity("lock_activation", &[&declaration.id, &locked.id]),
                evidence: locked.evidence.clone(),
                provenance,
                artifacts: Vec::new(),
                scope: declaration.scope,
                declared_by: declaration.declared_by.clone(),
            }),
        ));
    }
    // The blocker describes all observed versions, even when no association is
    // exact enough to contribute an activation row.
    let raw_observations = observations
        .iter()
        .map(|(package, version, _)| (*package, version.to_string(), None::<()>))
        .collect::<Vec<_>>();
    let ambiguous =
        brokk_bifrost_analysis::analyzer::dependency_support::ambiguous_package_versions(
            &raw_observations,
        );
    // Activation is workspace-wide, while configuration belongs to each
    // Cargo workspace. A known owner's row cannot certify a package model for
    // another owner whose source configuration is unresolved. Preserve the
    // former global refusal for source-changing/unknown config, while allowing
    // fully acquired source-neutral settings.
    if outcome.dependencies.iter().any(|row| {
        row.provenance.iter().any(|provenance| {
            provenance.key == "cargo.lock_reason"
                && provenance.value == "unresolved_cargo_configuration"
        })
    }) {
        let mut diagnostics = outcome
            .diagnostics
            .into_iter()
            .filter(|entry| entry.code.starts_with("limit."))
            .collect::<Vec<_>>();
        diagnostics.push(diagnostic("rust.lockfile.unresolved_configuration_activation",None,
            "Cargo source configuration is unresolved for an indexed owner; workspace-wide package model activation is not established"));
        return (Vec::new(), diagnostics, outcome.cancelled, ambiguous);
    }
    let mut rows = Vec::new();
    // Other acquisition diagnostics stay on the files-only evidence surface:
    // an unresolved association there already activates nothing here.
    let mut diagnostics = outcome
        .diagnostics
        .iter()
        .filter(|entry| entry.code.starts_with("limit."))
        .cloned()
        .collect::<Vec<_>>();
    for (package, activation) in workspace_version_activations(observations) {
        match activation {
            PackageVersionActivation::Unique {
                rows: mut candidates,
                ..
            } => rows.append(&mut candidates),
            PackageVersionActivation::Ambiguous(versions) => {
                let versions = versions.iter().map(ToString::to_string).collect::<Vec<_>>();
                // Recorded reads: decided from the selected Cargo.toml and Cargo.lock snapshots,
                // which the read ledger records (a failed snapshot read is an unattributed project
                // read, which refuses carry), and the acquired Cargo configuration, whose external
                // reads are recorded and refuse when incomplete.
                diagnostics.push(recorded_reads_diagnostic(
                    "rust.lockfile.ambiguous_activation",
                    None,
                    format!(
                        "members lock package {package} at versions {versions:?}; no version activates package-scoped semantic models"
                    ),
                ));
            }
        }
    }
    (rows, diagnostics, outcome.cancelled, ambiguous)
}

/// Interpret explicitly selected snapshots, including immutable revision or
/// overlay inputs. Nothing outside these snapshots participates in selection.
pub fn rust_file_dependency_evidence(
    root: &Path,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    limits: &DependencyFileEvidenceLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyFileEvidence {
    let configuration = selected_cargo_configuration(selected);
    rust_file_dependency_evidence_with_config_view(
        root,
        selected,
        &configuration,
        Default::default(),
        limits,
        cancellation,
    )
}

/// Pure projection from the recorded acquired configuration view. It performs
/// no filesystem or environment acquisition; a missing/partial view stays Unknown.
pub(crate) fn rust_file_dependency_evidence_with_config_view(
    root: &Path,
    selected: &[(ProjectFile, ProjectSourceSnapshot)],
    configuration: &RustCargoConfiguration,
    unavailable: brokk_bifrost_analysis::analyzer::store::SelectedUnavailableDependencyInputs<'_>,
    limits: &DependencyFileEvidenceLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyFileEvidence {
    // The selected input root is a snapshot namespace, not proof that Cargo
    // interpreted absolute declarations against a physical project directory.
    let cargo_root = Path::new("");
    let outcome = cargo_file_discovery_rows_with_configuration(
        root,
        cargo_root,
        selected,
        configuration,
        &discovery_limits(limits),
        cancellation,
    );
    let bytes = selected
        .iter()
        .filter(|(file, _)| cargo_input(file.rel_path()))
        .take(limits.max_files)
        .fold(0_usize, |total, (_, snapshot)| {
            total.saturating_add(snapshot.source().len())
        });
    let mut evidence = shared_file_evidence(cargo_root, outcome, bytes, limits);
    push_rust_toolchain_evidence(
        cargo_root,
        selected,
        configuration,
        unavailable,
        limits,
        &mut evidence,
    );
    evidence
}

/// One lock instance owned by the member a declaration belongs to: the
/// declaration's own instance when `via` is `None`, otherwise an instance that
/// `via`, the declaration's own instance, reaches through lock dependencies.
fn owned_lock_row(
    locked: &DependencyEvidence,
    declaration: &DependencyEvidence,
    via: Option<&DependencyEvidence>,
) -> DependencyEvidence {
    let mut associated = locked.clone();
    associated.declared_by = declaration.declared_by.clone();
    associated.scope = declaration.scope;
    associated.conditions.extend(
        declaration
            .conditions
            .iter()
            .filter(|condition| {
                via.is_none()
                    || !matches!(
                        condition.kind.as_str(),
                        "cargo.lock_association" | "cargo.lock_candidate"
                    )
            })
            .cloned(),
    );
    if let Some(via) = via {
        associated.conditions.push(DependencyCondition {
            kind: "cargo.lock_association".to_owned(),
            value: "transitive".to_owned(),
        });
        associated.conditions.push(DependencyCondition {
            kind: "cargo.lock_via".to_owned(),
            value: via
                .locator
                .clone()
                .expect("Cargo lock rows carry a locator"),
        });
    }
    for (kind, value) in [
        ("cargo.declaration_file", display(&declaration.build_file)),
        (
            "cargo.declaration_snapshot",
            declaration.source_digest.clone(),
        ),
        (
            "cargo.declaration_start_byte",
            declaration.byte_range.start.to_string(),
        ),
        (
            "cargo.declaration_end_byte",
            declaration.byte_range.end.to_string(),
        ),
    ] {
        associated.conditions.push(DependencyCondition {
            kind: kind.to_owned(),
            value,
        });
    }
    associated
        .conditions
        .sort_by(|left, right| (&left.kind, &left.value).cmp(&(&right.kind, &right.value)));
    associated.conditions.dedup();
    associated
}

fn discovery_limits(limits: &DependencyFileEvidenceLimits) -> DependencyPackLimits {
    let mut discovery = DependencyPackLimits {
        max_dependencies: limits.max_rows,
        max_source_files_per_artifact: limits.max_files,
        max_total_artifact_bytes: limits.max_total_bytes as u64,
        ..DependencyPackLimits::default()
    };
    discovery.producer.max_artifact_bytes = limits.max_file_bytes as u64;
    discovery
}

fn shared_file_evidence(
    root: &Path,
    outcome: DependencyDiscoveryOutcome,
    bytes: usize,
    limits: &DependencyFileEvidenceLimits,
) -> DependencyFileEvidence {
    let mut result = DependencyFileEvidence {
        files_read: outcome.profile.metadata_inputs_considered,
        bytes_read: bytes,
        ..DependencyFileEvidence::default()
    };
    let mut locks = HashMap::default();
    let mut associations = Vec::new();
    for row in &outcome.dependencies {
        let get = |key: &str| {
            row.provenance
                .iter()
                .find(|entry| entry.key == key)
                .map(|entry| entry.value.as_str())
        };
        let Some(package) = &row.evidence.package else {
            continue;
        };
        let kind = match get("evidence.kind") {
            Some("declared") => DependencyEvidenceKind::Declared,
            Some("locked") => DependencyEvidenceKind::Locked,
            _ => unreachable!("Cargo file producer emits declarations and locks"),
        };
        let start = get("evidence.start_byte").and_then(|value| value.parse().ok());
        let end = get("evidence.end_byte").and_then(|value| value.parse().ok());
        let path = PathBuf::from(get("evidence.file").expect("Cargo evidence source path"));
        let (Some(start), Some(end)) = (start, end) else {
            result.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Unresolved,
                build_file: path,
                byte_range: 0..0,
                message: "Cargo evidence has no exact parser range".to_owned(),
            });
            continue;
        };
        let source = if kind == DependencyEvidenceKind::Locked {
            get("cargo.source").map(str::to_owned)
        } else if let Some(git) = get("cargo.git") {
            Some(format!("git+{git}"))
        } else if let Some(path) = get("cargo.path") {
            cargo_selected_path(
                root,
                Path::new(get("cargo.source_base").unwrap_or("")),
                Path::new(path),
            )
            .map(|path| format!("path:{}", display(&path)))
        } else if let Some(registry) =
            get("cargo.registry").filter(|registry| *registry != "crates-io")
        {
            Some(format!("registry-name:{registry}"))
        } else {
            Some(CRATES_IO.to_owned())
        };
        let conditions = row
            .provenance
            .iter()
            .filter(|entry| {
                !matches!(
                    entry.key.as_str(),
                    "evidence.kind"
                        | "evidence.file"
                        | "evidence.snapshot_oid"
                        | "evidence.start_byte"
                        | "evidence.end_byte"
                        | "cargo.source"
                        | "cargo.version_requirement"
                )
            })
            .map(|entry| DependencyCondition {
                kind: entry.key.clone(),
                value: entry.value.clone(),
            })
            .collect::<Vec<_>>();
        let complete = (kind == DependencyEvidenceKind::Locked || source.is_some())
            && get("cargo.workspace_incomplete") != Some("true");
        let fact = DependencyEvidence {
            ecosystem: "cargo".to_owned(),
            package: package.name.clone(),
            kind,
            version_requirement: get("cargo.version_requirement").map(str::to_owned),
            exact_version: package.version.as_ref().map(ToString::to_string),
            source,
            locator: Some(row.id.clone()),
            declared_by: row.declared_by.clone(),
            scope: row.scope,
            conditions,
            build_file: path,
            source_digest: get("evidence.snapshot_oid")
                .expect("Cargo snapshot identity")
                .to_owned(),
            byte_range: start..end,
            complete,
        };
        if kind == DependencyEvidenceKind::Locked {
            locks.insert(row.id.as_str(), fact.clone());
        }
        if kind == DependencyEvidenceKind::Declared
            && get("cargo.lock_association") == Some("exact")
        {
            associations.push((
                get("cargo.lock_candidate").expect("exact association has a candidate"),
                fact.clone(),
            ));
        }
        result.rows.push(fact);
    }
    // Owned rows: each exact declaration's own lock instance, then the lock
    // instances that instance reaches through the lockfile's `dependencies`
    // edges (#9055). A transitive row names the direct instance it came
    // through; a member that reaches one instance twice in one scope owns it
    // once, and a direct association wins over a transitive one.
    let mut owned = HashSet::default();
    let mut direct = Vec::new();
    for (candidate, declaration) in associations {
        if result.rows.len() >= limits.max_rows {
            result.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Limit,
                build_file: declaration.build_file,
                byte_range: declaration.byte_range,
                message: "Cargo associated lock row limit exceeded".to_owned(),
            });
            break;
        }
        let Some(locked) = locks.get(candidate) else {
            result.gaps.push(DependencyEvidenceGap {
                kind: DependencyEvidenceGapKind::Unresolved,
                build_file: declaration.build_file,
                byte_range: declaration.byte_range,
                message: "associated lock evidence was omitted by an acquisition limit".to_owned(),
            });
            continue;
        };
        owned.insert((
            declaration.declared_by.clone(),
            locked.locator.clone(),
            declaration.scope,
        ));
        result.rows.push(owned_lock_row(locked, &declaration, None));
        direct.push((locked, declaration));
    }
    let mut lockfiles = HashMap::<&Path, Vec<&DependencyEvidence>>::default();
    for locked in locks.values() {
        lockfiles
            .entry(locked.build_file.as_path())
            .or_default()
            .push(locked);
    }
    let mut unresolved_references = HashSet::default();
    'closure: for (root, declaration) in &direct {
        let mut visited = HashSet::default();
        visited.insert(root.locator.as_deref());
        let mut pending = vec![*root];
        while let Some(parent) = pending.pop() {
            for reference in parent
                .conditions
                .iter()
                .filter(|condition| condition.kind == "cargo.lock_dependency")
                .map(|condition| condition.value.as_str())
            {
                let targets = cargo_lock_reference(reference).map(|(name, version, source)| {
                    lockfiles[parent.build_file.as_path()]
                        .iter()
                        .copied()
                        .filter(|candidate| {
                            candidate.package == name
                                && version.is_none_or(|version| {
                                    candidate.exact_version.as_deref() == Some(version)
                                })
                                && source.is_none_or(|source| {
                                    candidate.source.as_deref() == Some(source)
                                })
                        })
                        .collect::<Vec<_>>()
                });
                let target = match targets.as_deref() {
                    Ok([target]) => *target,
                    resolved => {
                        if unresolved_references.insert((parent.locator.as_deref(), reference)) {
                            result.gaps.push(DependencyEvidenceGap {
                                kind: DependencyEvidenceGapKind::Unresolved,
                                build_file: parent.build_file.clone(),
                                byte_range: parent.byte_range.clone(),
                                message: format!(
                                    "lock dependency {reference:?} of {} {:?} names {} lock instances ({:?}); the owning members' lock closure is unresolved",
                                    parent.package,
                                    parent.exact_version,
                                    resolved.as_ref().map_or(0, |targets| targets.len()),
                                    resolved.as_ref().err()
                                ),
                            });
                        }
                        continue;
                    }
                };
                if !visited.insert(target.locator.as_deref()) {
                    continue;
                }
                pending.push(target);
                if !owned.insert((
                    declaration.declared_by.clone(),
                    target.locator.clone(),
                    declaration.scope,
                )) {
                    continue;
                }
                if result.rows.len() >= limits.max_rows {
                    result.gaps.push(DependencyEvidenceGap {
                        kind: DependencyEvidenceGapKind::Limit,
                        build_file: declaration.build_file.clone(),
                        byte_range: declaration.byte_range.clone(),
                        message: "Cargo transitive lock row limit exceeded".to_owned(),
                    });
                    break 'closure;
                }
                result
                    .rows
                    .push(owned_lock_row(target, declaration, Some(*root)));
            }
        }
    }
    for entry in outcome.diagnostics {
        let kind = if entry.code == "rust.evidence.cancelled" {
            DependencyEvidenceGapKind::Cancelled
        } else if entry.code.starts_with("limit.") {
            DependencyEvidenceGapKind::Limit
        } else if entry.code.contains("duplicate") {
            DependencyEvidenceGapKind::Conflict
        } else if entry.code.contains("missing") {
            DependencyEvidenceGapKind::Missing
        } else if entry.code.contains("invalid") || entry.code.contains("inexact") {
            DependencyEvidenceGapKind::Malformed
        } else if entry.code.contains("unsupported") || entry.code.contains("configuration") {
            DependencyEvidenceGapKind::Unsupported
        } else {
            DependencyEvidenceGapKind::Unresolved
        };
        result.gaps.push(DependencyEvidenceGap {
            kind,
            build_file: entry.location.map(PathBuf::from).unwrap_or_default(),
            byte_range: 0..0,
            message: entry.message,
        });
    }
    if outcome.cancelled
        && !result
            .gaps
            .iter()
            .any(|gap| gap.kind == DependencyEvidenceGapKind::Cancelled)
    {
        result.gaps.push(DependencyEvidenceGap {
            kind: DependencyEvidenceGapKind::Cancelled,
            build_file: PathBuf::new(),
            byte_range: 0..0,
            message: "Cargo evidence acquisition cancelled".to_owned(),
        });
    }
    if outcome.suppressed_diagnostics.errors > 0 {
        result.gaps.push(DependencyEvidenceGap {
            kind: DependencyEvidenceGapKind::Limit,
            build_file: PathBuf::new(),
            byte_range: 0..0,
            message: format!(
                "Cargo diagnostic limit omitted {} errors",
                outcome.suppressed_diagnostics.errors
            ),
        });
    }
    let mut retained_bytes = 0_usize;
    let mut exceeded = false;
    result.rows.retain(|row| {
        let bytes = row
            .package
            .len()
            .saturating_add(row.source_digest.len())
            .saturating_add(row.conditions.iter().fold(0_usize, |total, condition| {
                total
                    .saturating_add(condition.kind.len())
                    .saturating_add(condition.value.len())
            }));
        retained_bytes = retained_bytes.saturating_add(bytes);
        let retain = retained_bytes <= limits.max_total_bytes;
        exceeded |= !retain;
        retain
    });
    if exceeded {
        result.gaps.push(DependencyEvidenceGap {
            kind: DependencyEvidenceGapKind::Limit,
            build_file: PathBuf::new(),
            byte_range: 0..0,
            message: "Cargo associated evidence exceeds retained byte limit".to_owned(),
        });
    }
    result.rows.sort_by_key(DependencyEvidence::id);
    result
}

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: reached unit lock association must use the actual build root"
    )]
    fn selected_patch_uses_reaching_build_roots_lock() {
        use super::*;
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociation, CargoLockAssociationKey,
        };
        use brokk_bifrost_rust::selected_context::{
            RustCargoDependencyKind, RustSelectedManifestMount, RustTargetConfigurationWorkspace,
        };
        let make = |path, source| RustSelectedManifestMount::from_source(path, source).unwrap();
        let a = make(
            "a/Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='../b'}\n[patch.crates-io]\nwidget={path='../x'}\n",
        );
        let b = make(
            "b/Cargo.toml",
            "[package]\nname='b'\nversion='0.1.0'\n[dependencies]\nwidget='1'\n[patch.crates-io]\nwidget={path='../y'}\n",
        );
        let key = CargoLockAssociationKey {
            owner_manifest: "b/Cargo.toml".into(),
            owner_manifest_oid: b.content_oid,
            dependency_key: "widget".into(),
            dependency_kind: RustCargoDependencyKind::Normal,
            target_predicate: None,
        };
        let x = make(
            "x/Cargo.toml",
            "[package]\nname='widget'\nversion='1.0.0'\n",
        );
        let y = make(
            "y/Cargo.toml",
            "[package]\nname='widget'\nversion='1.1.0'\n",
        );
        let workspace = RustTargetConfigurationWorkspace::new(vec![a, b, x, y]);
        let lock = |v: &str| {
            format!(
                "version=3\n[[package]]\nname='b'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='{v}'\n"
            )
        };
        let inputs = [
            ("a/Cargo.lock", lock("1.0.0")),
            ("b/Cargo.lock", lock("1.1.0")),
        ]
        .into_iter()
        .map(|(path, contents)| {
            (
                path.to_string(),
                git2::Oid::hash_object(git2::ObjectType::Blob, contents.as_bytes())
                    .unwrap()
                    .to_string(),
                contents.into_bytes(),
            )
        })
        .collect::<Vec<_>>();
        let catalog = SelectedCargoLockCatalog::from_selected_inputs(
            &inputs,
            &workspace,
            &Default::default(),
            &mut || Ok(()),
        )
        .unwrap();
        for (root, expected) in [("a", "x/Cargo.toml"), ("b", "y/Cargo.toml")] {
            let proofs = catalog
                .associations_for_build_root(
                    Path::new(root),
                    &["b/Cargo.toml".into()],
                    &workspace,
                    &RustCargoConfiguration::default(),
                    &Default::default(),
                    &mut || Ok(()),
                )
                .unwrap();
            let Some(CargoLockAssociation::LocalPatch { package, evidence }) = proofs.get(&key)
            else {
                panic!(
                    "missing local proof for root {root}: {:?}",
                    proofs.get(&key)
                );
            };
            assert_eq!(evidence.manifest, Path::new(expected));
            assert_eq!(package.lock_path, Path::new(root).join("Cargo.lock"));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: a compatible local patch is only a Cargo candidate"
    )]
    fn selected_patch_requires_the_recorded_owner_lock_edge() {
        use super::*;
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociation, CargoLockAssociationKey,
        };
        use brokk_bifrost_rust::selected_context::{
            RustSelectedManifestMount, RustTargetConfigurationWorkspace,
        };
        fn check(requirement: &str, lock: Option<&str>) -> CargoLockAssociation {
            let manifest = RustSelectedManifestMount::from_source("Cargo.toml", &format!("[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nfoo={requirement}\n[patch.crates-io]\nfoo={{path='foo'}}\n")).unwrap();
            let key = CargoLockAssociationKey {
                owner_manifest: PathBuf::from("Cargo.toml"),
                owner_manifest_oid: manifest.content_oid,
                dependency_key: "foo".into(),
                dependency_kind:
                    brokk_bifrost_rust::selected_context::RustCargoDependencyKind::Normal,
                target_predicate: None,
            };
            let foo = RustSelectedManifestMount::from_source(
                "foo/Cargo.toml",
                "[package]\nname='foo'\nversion='1.0.0'\n[lib]\nname='core'\n",
            )
            .unwrap();
            let workspace = RustTargetConfigurationWorkspace::new(vec![manifest, foo]);
            let inputs = lock
                .into_iter()
                .map(|lock| {
                    (
                        "Cargo.lock".to_string(),
                        git2::Oid::hash_object(git2::ObjectType::Blob, lock.as_bytes())
                            .unwrap()
                            .to_string(),
                        lock.as_bytes().to_vec(),
                    )
                })
                .collect::<Vec<_>>();
            let catalog = SelectedCargoLockCatalog::from_selected_inputs(
                &inputs,
                &workspace,
                &Default::default(),
                &mut || Ok(()),
            )
            .unwrap();
            catalog
                .associations_for_workspace(
                    Path::new(""),
                    &workspace,
                    &RustCargoConfiguration::default(),
                    &mut || Ok(()),
                )
                .unwrap()
                .remove(&key)
                .unwrap()
        }
        let local = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\n";
        let registry = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n[[package]]\nname='foo'\nversion='1.0.0'\n";
        let ambiguous = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo 1.0.0', 'foo 2.0.0']\n[[package]]\nname='foo'\nversion='1.0.0'\n[[package]]\nname='foo'\nversion='2.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n";
        let stale = "version=3\n[[package]]\nname='app'\nversion='0.2.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\n";
        for requirement in ["'1'", "{version='1'}"] {
            assert!(matches!(
                check(requirement, Some(local)),
                CargoLockAssociation::LocalPatch { .. }
            ));
            assert!(matches!(
                check(requirement, None),
                CargoLockAssociation::MissingLockfile
            ));
            assert!(matches!(
                check(requirement, Some(registry)),
                CargoLockAssociation::SourceOrVersionMismatch
            ));
            assert!(matches!(
                check(requirement, Some(ambiguous)),
                CargoLockAssociation::ConditionalAmbiguity
            ));
            assert!(matches!(
                check(requirement, Some(stale)),
                CargoLockAssociation::AmbiguousOwner
            ));
        }
        let stale_version = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='2.0.0'\n";
        assert!(matches!(
            check("'1'", Some(stale_version)),
            CargoLockAssociation::SourceOrVersionMismatch
        ));
        let malformed_checksum = format!("{local}checksum='bad'\n");
        assert!(matches!(
            check("'1'", Some(&malformed_checksum)),
            CargoLockAssociation::MalformedChecksum
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17001: an explicit package equal to the key skips the lock association, implicit stays eligible"
    )]
    fn explicit_package_equal_to_the_key_skips_the_lock_association() {
        use super::*;
        use brokk_bifrost_rust::cargo_lock_identity::{
            CargoLockAssociation, CargoLockAssociationKey,
        };
        use brokk_bifrost_rust::selected_context::{
            RustCargoDependencyKind, RustSelectedManifestMount, RustTargetConfigurationWorkspace,
        };
        let make = |path: &str, source: &str| {
            RustSelectedManifestMount::from_source(path, source).unwrap()
        };
        let lock = "version=3\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.0.0'\n";
        // One fixture shape for every case: the workspace root holds the
        // patch, the member declares the dependency either directly
        // (`member`) or through `[workspace.dependencies]` (`inherited`).
        let association = |member: &str, inherited: Option<&str>| {
            let root = make(
                "Cargo.toml",
                &match inherited {
                    Some(dependency) => format!(
                        "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget={dependency}\n[patch.crates-io]\nwidget={{path='widget'}}\n"
                    ),
                    None => {
                        "[workspace]\nmembers=['app']\n[patch.crates-io]\nwidget={path='widget'}\n"
                            .to_string()
                    }
                },
            );
            let app = make(
                "app/Cargo.toml",
                &format!(
                    "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget={member}\n"
                ),
            );
            let key = CargoLockAssociationKey {
                owner_manifest: PathBuf::from("app/Cargo.toml"),
                owner_manifest_oid: app.content_oid,
                dependency_key: "widget".into(),
                dependency_kind: RustCargoDependencyKind::Normal,
                target_predicate: None,
            };
            let widget = make(
                "widget/Cargo.toml",
                "[package]\nname='widget'\nversion='1.0.0'\n",
            );
            let workspace = RustTargetConfigurationWorkspace::new(vec![root, app, widget]);
            let catalog = SelectedCargoLockCatalog::from_selected_inputs(
                &[(
                    "Cargo.lock".to_string(),
                    git2::Oid::hash_object(git2::ObjectType::Blob, lock.as_bytes())
                        .unwrap()
                        .to_string(),
                    lock.as_bytes().to_vec(),
                )],
                &workspace,
                &Default::default(),
                &mut || Ok(()),
            )
            .unwrap();
            catalog
                .associations_for_workspace(
                    Path::new(""),
                    &workspace,
                    &RustCargoConfiguration::default(),
                    &mut || Ok(()),
                )
                .unwrap()
                .remove(&key)
        };
        // Direct entries are validated when the selected manifest is mounted.
        let invalid = RustSelectedManifestMount::from_source(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget={version='1',package=true}",
        )
        .expect_err("a direct package name must be a string");
        assert!(
            invalid.contains("dependency widget has invalid package"),
            "{invalid}"
        );
        assert!(
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                "[workspace]\n[workspace.dependencies]\nwidget={version='1',package=true}",
            )
            .is_err()
        );
        // An unrenamed requirement keeps its lock-association proof; an
        // explicit string package equal to the key binds the key, so no lock
        // association is computed for it.
        for (member, inherited, eligible) in [
            ("'1'", None, true),
            ("{version='1',package='widget'}", None, false),
            ("{workspace=true}", Some("'1'"), true),
            (
                "{workspace=true}",
                Some("{version='1',package='widget'}"),
                false,
            ),
        ] {
            let proof = association(member, inherited);
            if eligible {
                assert!(
                    matches!(proof, Some(CargoLockAssociation::LocalPatch { .. })),
                    "member={member} inherited={inherited:?}: {proof:?}"
                );
            } else {
                assert_eq!(proof, None, "member={member} inherited={inherited:?}");
            }
        }
    }

    use crate::analyzer::rust::file_dependency_evidence::*;

    fn root() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(r"C:\cargo-evidence")
        } else {
            PathBuf::from("/cargo-evidence")
        }
    }
    fn inputs(files: &[(&str, &str)]) -> Vec<(ProjectFile, ProjectSourceSnapshot)> {
        files
            .iter()
            .map(|(path, source)| {
                (
                    ProjectFile::new(root(), PathBuf::from(path)),
                    ProjectSourceSnapshot::disk(*source),
                )
            })
            .collect()
    }
    fn evidence(files: &[(&str, &str)]) -> DependencyDiscoveryOutcome {
        cargo_file_discovery_rows(
            &root(),
            &inputs(files),
            &DependencyPackLimits::default(),
            None,
        )
    }
    fn values<'a>(row: &'a ResolvedDependency, key: &'a str) -> impl Iterator<Item = &'a str> {
        row.provenance
            .iter()
            .filter(move |entry| entry.key == key)
            .map(|entry| entry.value.as_str())
    }
    fn declared<'a>(
        outcome: &'a DependencyDiscoveryOutcome,
        file: &str,
        alias: &str,
        kind: &str,
    ) -> &'a ResolvedDependency {
        outcome
            .dependencies
            .iter()
            .find(|row| {
                values(row, "evidence.kind").any(|value| value == "declared")
                    && values(row, "evidence.file").any(|value| value == file)
                    && values(row, "cargo.alias").any(|value| value == alias)
                    && values(row, "cargo.dependency_kind").any(|value| value == kind)
            })
            .unwrap_or_else(|| panic!("missing declaration {file} {alias} {kind}: {outcome:?}"))
    }
    const WORKSPACE: &str = r#"
[workspace]
members = ["alpha", "beta"]
[workspace.package]
version = "0.1.0"
[workspace.dependencies]
renamed = { package = "widget", version = "1", default-features = false, features = ["serde"] }
single = "1"
[patch.crates-io]
patched = { path = "patched" }
"#;
    const ALPHA: &str = r#"
[package]
name = "alpha"
version.workspace = true
[dependencies]
renamed = { workspace = true, optional = true, features = ["fast"] }
single.workspace = true
patched = "3"
[dev-dependencies]
widget = "2"
[build-dependencies]
helper = "1"
[target.'cfg(windows)'.dependencies]
conditional = { package = "widget", version = "1", optional = true }
[features]
default = ["dep:renamed"]
fast = ["renamed?/fast"]
"#;
    const BETA: &str = "[package]\nname='beta'\nversion='0.1.0'\n[dependencies]\nwidget='2'\n";
    const PATCHED: &str = "[package]\nname='patched'\nversion='3.2.1'\n";
    const LOCK: &str = r#"
version = 4
[[package]]
name = "alpha"
version = "0.1.0"
dependencies = ["widget 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)", "widget 2.3.4 (registry+https://github.com/rust-lang/crates.io-index)", "single", "helper", "patched"]
[[package]]
name = "beta"
version = "0.1.0"
dependencies = ["widget 2.3.4 (registry+https://github.com/rust-lang/crates.io-index)"]
[[package]]
name = "widget"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
[[package]]
name = "widget"
version = "2.3.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "widget"
version = "1.2.3"
source = "registry+https://other.example/index"
[[package]]
name = "single"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "helper"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "patched"
version = "3.2.1"
[[package]]
name = "lock-only"
version = "9.9.9"
source = "git+https://git.example/unused#abcdef"
"#;
    fn fixture() -> Vec<(&'static str, &'static str)> {
        vec![
            ("Cargo.toml", WORKSPACE),
            ("alpha/Cargo.toml", ALPHA),
            ("beta/Cargo.toml", BETA),
            ("patched/Cargo.toml", PATCHED),
            ("Cargo.lock", LOCK),
        ]
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17979: Cargo activation must outlive the file evidence row budget"
    )]
    fn cargo_activation_has_independent_row_budget() {
        use brokk_bifrost_core::analyzer::{Language, project::TestProject};
        let temp = tempfile::tempdir().unwrap();
        for (path, source) in fixture() {
            let file = temp.path().join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, source).unwrap();
        }
        let project = TestProject::new(temp.path(), Language::Rust);
        let config = RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        let limits = DependencyPackLimits {
            max_dependencies: 2,
            max_activation_inventory_rows: 100,
            ..Default::default()
        };
        let (ordinary, _, _, _) =
            acquire_cargo_discovery_rows_with_configuration(&project, &limits, None, Some(&config));
        let (activation, _, _, _) = acquire_cargo_activation_rows_with_configuration(
            &project,
            &limits,
            None,
            Some(&config),
        );
        assert_eq!(ordinary.dependencies.len(), 2);
        assert!(activation.dependencies.len() > ordinary.dependencies.len());
        assert!(
            !activation
                .diagnostics
                .iter()
                .any(|d| d.code == "limit.dependencies")
        );
    }

    #[test]
    fn foreign_workspace_bridge_cannot_prove_child_membership() {
        let lock = format!(
            "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['bridge']\n[[package]]\nname='bridge'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='{CRATES_IO}'\n"
        );
        for members in ["'app'", "'app','bridge'"] {
            let workspace =
                format!("[workspace]\nmembers=[{members}]\n[workspace.dependencies]\nwidget='1'\n");
            for (pointer, admitted) in [("..", true), ("../..", false)] {
                let bridge = format!(
                    "[package]\nname='bridge'\nversion='0.1.0'\nworkspace='{pointer}'\n[dependencies]\nchild={{path='../child'}}\n"
                );
                let outcome = evidence(&[
                    ("Cargo.toml", &workspace),
                    (
                        "app/Cargo.toml",
                        "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nbridge={path='../bridge'}\n",
                    ),
                    ("bridge/Cargo.toml", &bridge),
                    (
                        "child/Cargo.toml",
                        "[package]\nname='child'\nversion='0.1.0'\n[dependencies]\nwidget.workspace=true\n",
                    ),
                    ("Cargo.lock", &lock),
                ]);
                let child = declared(&outcome, "child/Cargo.toml", "widget", "normal");
                assert_eq!(
                    values(child, "cargo.lock_association").next() == Some("exact"),
                    admitted,
                    "{members}: {pointer}"
                );
                assert_eq!(child.evidence.package.is_some(), admitted);
                assert_eq!(
                    values(child, "cargo.inherited_from").next().is_some(),
                    admitted
                );
                let child_owner = member_entity(Path::new("child")).unwrap().id().to_string();
                let shared = shared_file_evidence(
                    &root(),
                    outcome,
                    0,
                    &DependencyFileEvidenceLimits::default(),
                );
                assert_eq!(
                    shared
                        .rows
                        .iter()
                        .any(|row| row.kind == DependencyEvidenceKind::Locked
                            && row.package == "widget"
                            && row.declared_by.as_deref() == Some(child_owner.as_str())),
                    admitted
                );
                if !admitted {
                    assert!(!shared.gaps.is_empty());
                }
            }
        }
    }

    #[test]
    fn unresolved_patch_competitor_cannot_prove_exact_lock() {
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\n";
        for (contender, exact) in [
            ("path='good'", true),
            ("path='old'", true),
            ("path='wrong'", true),
            ("path='good',base='workspace'", false),
            ("path='../escape'", false),
            ("path='missing'", false),
            ("git='https://example.com/widget'", false),
        ] {
            let workspace = format!(
                "[workspace]\nmembers=['app']\n[patch.crates-io]\ngood={{package='widget',path='good'}}\nother={{package='widget',{contender}}}\n"
            );
            let outcome = evidence(&[
                ("Cargo.toml", &workspace),
                (
                    "app/Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget='1'\n",
                ),
                (
                    "good/Cargo.toml",
                    "[package]\nname='widget'\nversion='1.2.3'\n",
                ),
                (
                    "old/Cargo.toml",
                    "[package]\nname='widget'\nversion='2.0.0'\n",
                ),
                (
                    "wrong/Cargo.toml",
                    "[package]\nname='other'\nversion='1.2.3'\n",
                ),
                ("Cargo.lock", lock),
            ]);
            let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
            assert_eq!(
                values(row, "cargo.lock_association").next() == Some("exact"),
                exact,
                "{contender}"
            );
            assert_eq!(values(row, "cargo.path_candidate").next().is_some(), exact);
            let shared = shared_file_evidence(
                &root(),
                outcome,
                0,
                &DependencyFileEvidenceLimits::default(),
            );
            let app_owner = member_entity(Path::new("app")).unwrap().id().to_string();
            assert_eq!(
                shared
                    .rows
                    .iter()
                    .any(|row| row.kind == DependencyEvidenceKind::Locked
                        && row.package == "widget"
                        && row.declared_by.as_deref() == Some(app_owner.as_str())),
                exact
            );
            if !exact {
                assert!(!shared.gaps.is_empty());
            }
        }
    }

    #[test]
    fn unclassifiable_patch_does_not_fall_back_to_registry_lock() {
        let lock = format!(
            "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='{CRATES_IO}'\n"
        );
        for (patch, exact) in [
            ("alien={path='alien'}", true),
            ("alien=7", false),
            ("alien={package=7,path='alien'}", false),
        ] {
            let workspace = format!("[workspace]\nmembers=['app']\n[patch.crates-io]\n{patch}\n");
            let outcome = evidence(&[
                ("Cargo.toml", &workspace),
                (
                    "app/Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget='1'\n",
                ),
                ("Cargo.lock", &lock),
            ]);
            let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
            assert_eq!(
                values(row, "cargo.lock_association").next() == Some("exact"),
                exact,
                "{patch}"
            );
        }
    }

    #[test]
    fn renamed_patch_key_does_not_compete_with_its_old_name() {
        let outcome = evidence(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers=['app']\n[patch.crates-io]\nwidget={package='other',git='https://example.com/other'}\nlocal={package='widget',path='local'}\n",
            ),
            (
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget='1'\n",
            ),
            (
                "local/Cargo.toml",
                "[package]\nname='widget'\nversion='1.2.3'\n",
            ),
            (
                "Cargo.lock",
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\n",
            ),
        ]);
        let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
        assert_eq!(values(row, "cargo.lock_association").next(), Some("exact"));
        assert_eq!(
            values(row, "cargo.path_candidate").next(),
            Some("local/Cargo.toml")
        );
    }

    #[test]
    fn selected_config_wrapper_does_not_treat_snapshot_root_as_cargo_authority() {
        use brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport;
        use brokk_bifrost_rust::cargo_config::acquired::{
            RustCargoAcquiredConfigView, RustCargoConfigOwnerFacts,
        };
        use brokk_bifrost_rust::cargo_config::{RustCargoConfigSourceEffect, RustStdlibBuildMode};
        let mut view = RustCargoAcquiredConfigView {
            complete: true,
            ..Default::default()
        };
        view.owners.insert(
            PathBuf::new(),
            RustCargoConfigOwnerFacts {
                workspace: PathBuf::new(),
                targets: Vec::new(),
                target_configured: false,
                target_defining: Vec::new(),
                target_unsupported: false,
                build_mode: RustStdlibBuildMode::Prebuilt,
                cfg_atoms: Default::default(),
                host_cfg_atoms: Default::default(),
                has_extern_flags: false,
                source_effect: RustCargoConfigSourceEffect::Preserves,
                complete: true,
                external_source_unresolved: false,
                local_layers: Vec::new(),
            },
        );
        let absolute = root().join("child").to_string_lossy().replace('\\', "/");
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\n";
        for (path, proven) in [(absolute.as_str(), false), ("../child", true)] {
            let app = format!(
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nchild={{path='{path}'}}\n"
            );
            let selected = inputs(&[
                ("Cargo.toml", "[workspace]\nmembers=['app']\n"),
                ("app/Cargo.toml", &app),
                (
                    "child/Cargo.toml",
                    "[package]\nname='child'\nversion='0.1.0'\n",
                ),
                ("Cargo.lock", lock),
            ]);
            let rows = super::super::RustSupport
                .selected_dependency_file_evidence_with_rust_config(
                    &root(),
                    &selected
                        .iter()
                        .map(|(file, source)| (file.clone(), source.clone(), Some(true)))
                        .collect::<Vec<_>>(),
                    Some(&view),
                    Default::default(),
                    &DependencyFileEvidenceLimits::default(),
                );
            let row = rows
                .rows
                .iter()
                .find(|row| row.kind == DependencyEvidenceKind::Declared && row.package == "child")
                .unwrap();
            assert_eq!(row.source.as_deref(), proven.then_some("path:child"));
            assert_eq!(row.complete, proven);
            assert!(!row.byte_range.is_empty());
            assert_eq!(
                row.conditions
                    .iter()
                    .any(|c| c.kind == "cargo.lock_association" && c.value == "exact"),
                proven
            );
            assert_eq!(
                rows.rows
                    .iter()
                    .any(|row| row.kind == DependencyEvidenceKind::Locked
                        && row.package == "child"
                        && row.declared_by.is_some()),
                proven
            );
            if !proven {
                assert!(!rows.gaps.is_empty());
            }
        }
        let workspace_path = root().to_string_lossy().replace('\\', "/");
        let app = format!(
            "[package]\nname='app'\nversion='0.1.0'\nrust-version='1.70'\nworkspace='{workspace_path}'\n[dependencies]\nwidget.workspace=true\n"
        );
        let selected = inputs(&[
            (
                "Cargo.toml",
                "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget='1'\n",
            ),
            ("app/Cargo.toml", &app),
            (
                "Cargo.lock",
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n",
            ),
        ]);
        let rows = super::super::RustSupport.selected_dependency_file_evidence_with_rust_config(
            &root(),
            &selected
                .iter()
                .map(|(file, source)| (file.clone(), source.clone(), Some(true)))
                .collect::<Vec<_>>(),
            Some(&view),
            Default::default(),
            &DependencyFileEvidenceLimits::default(),
        );
        assert!(rows.rows.iter().any(|row| {
            row.conditions
                .iter()
                .any(|c| c.kind == "rust.toolchain_evidence" && c.value == "workspace_unavailable")
        }));
        assert!(
            rows.rows
                .iter()
                .all(|row| row.package != "widget" || row.declared_by.is_none())
        );
        assert!(!rows.gaps.is_empty());
    }

    #[test]
    fn acquired_physical_root_can_prove_absolute_path() {
        use brokk_bifrost_core::analyzer::{Language, project::TestProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let absolute = root.join("child").to_string_lossy().replace('\\', "/");
        let files = [
            ("Cargo.toml", "[workspace]\nmembers=['app']\n".to_owned()),
            ("app/Cargo.toml", format!("[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nchild={{path='{absolute}'}}\n")),
            ("child/Cargo.toml", "[package]\nname='child'\nversion='0.1.0'\n".to_owned()),
            ("Cargo.lock", "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\n".to_owned()),
        ];
        for (path, source) in files {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, source).unwrap();
        }
        let project = TestProject::new(root, Language::Rust);
        let config = RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        let (outcome, bytes, _, _) = acquire_cargo_discovery_rows_with_configuration(
            &project,
            &DependencyPackLimits::default(),
            None,
            Some(&config),
        );
        let row = declared(&outcome, "app/Cargo.toml", "child", "normal");
        assert_eq!(values(row, "cargo.lock_association").next(), Some("exact"));
        let shared = shared_file_evidence(
            root,
            outcome,
            bytes,
            &DependencyFileEvidenceLimits::default(),
        );
        let row = shared
            .rows
            .iter()
            .find(|row| row.kind == DependencyEvidenceKind::Declared && row.package == "child")
            .unwrap();
        assert_eq!(row.source.as_deref(), Some("path:child"));
    }

    #[test]
    fn acquired_physical_workspace_pointer_preserves_inherited_lock() {
        use brokk_bifrost_core::analyzer::{Language, project::TestProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let pointer = root.to_string_lossy().replace('\\', "/");
        let files = [
            (
                "Cargo.toml",
                "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget='1'\n".to_owned(),
            ),
            (
                "app/Cargo.toml",
                format!(
                    "[package]\nname='app'\nversion='0.1.0'\nworkspace='{pointer}'\n[dependencies]\nwidget.workspace=true\n"
                ),
            ),
            (
                "Cargo.lock",
                format!(
                    "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.0.0'\nsource='{CRATES_IO}'\n"
                ),
            ),
        ];
        for (path, source) in files {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, source).unwrap();
        }
        let project = TestProject::new(root, Language::Rust);
        let config = RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        let (outcome, _, _, _) = acquire_cargo_discovery_rows_with_configuration(
            &project,
            &DependencyPackLimits::default(),
            None,
            Some(&config),
        );
        let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
        assert_eq!(
            values(row, "cargo.inherited_from").next(),
            Some("Cargo.toml")
        );
        assert_eq!(
            values(row, "cargo.lock_association").next(),
            Some("exact"),
            "{outcome:?}"
        );
    }

    #[test]
    fn physical_root_resolves_workspace_pointer_but_snapshot_and_escape_do_not() {
        let physical = root();
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n";
        let workspace = "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget='1'\n";
        let config = RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        for (pointer, cargo_root, exact) in [
            (physical.clone(), physical.as_path(), true),
            (physical.clone(), Path::new(""), false),
            (
                physical.parent().unwrap().join("outside"),
                physical.as_path(),
                false,
            ),
        ] {
            let pointer = pointer.to_string_lossy().replace('\\', "/");
            let app = format!(
                "[package]\nname='app'\nversion='0.1.0'\nworkspace='{pointer}'\n[dependencies]\nwidget.workspace=true\n"
            );
            let selected = inputs(&[
                ("Cargo.toml", workspace),
                ("app/Cargo.toml", &app),
                ("Cargo.lock", lock),
            ]);
            let result = cargo_file_discovery_rows_with_configuration(
                &physical,
                cargo_root,
                &selected,
                &config,
                &DependencyPackLimits::default(),
                None,
            );
            let row = declared(&result, "app/Cargo.toml", "widget", "normal");
            assert_eq!(
                values(row, "cargo.lock_association").next() == Some("exact"),
                exact,
                "{result:?}"
            );
            assert_eq!(row.evidence.package.is_some(), exact);
            assert_eq!(values(row, "cargo.inherited_from").next().is_some(), exact);
        }
    }

    #[test]
    fn acquired_absolute_path_reaches_invalid_workspace() {
        use brokk_bifrost_core::analyzer::{Language, project::TestProject};
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let path = root.join("foreign").to_string_lossy().replace('\\', "/");
        let files = [
            ("Cargo.toml", "[workspace]\nmembers=['app']\n".to_owned()),
            ("app/Cargo.toml", format!("[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nforeign={{path='{path}'}}\nfoo='1'\n")),
            ("foreign/Cargo.toml", "[package]\nname='foreign'\nversion='0.1.0'\n[workspace]\n[workspace.dependencies]\nwidget={}\n[dependencies]\nwidget.workspace=true\n".to_owned()),
            ("Cargo.lock", format!("version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='{CRATES_IO}'\n")),
        ];
        for (path, source) in files {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, source).unwrap();
        }
        let project = TestProject::new(root, Language::Rust);
        let config = RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        let (outcome, _, _, _) = acquire_cargo_discovery_rows_with_configuration(
            &project,
            &DependencyPackLimits::default(),
            None,
            Some(&config),
        );
        let row = declared(&outcome, "app/Cargo.toml", "foo", "normal");
        assert_ne!(values(row, "cargo.lock_association").next(), Some("exact"));
        assert_eq!(
            values(row, "cargo.workspace_incomplete").next(),
            Some("true")
        );
        assert!(!outcome.complete);
    }

    #[test]
    fn physical_absolute_reached_invalid_workspace_blocks_sibling_lock() {
        let physical = root();
        let path = physical
            .join("foreign")
            .to_string_lossy()
            .replace('\\', "/");
        let app = format!(
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nforeign={{path='{path}'}}\nfoo='1'\n"
        );
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n";
        let config = RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        for (dependency, exact) in [("{}", false), ("'1'", true)] {
            let foreign = format!(
                "[package]\nname='foreign'\nversion='0.1.0'\n[workspace]\n[workspace.dependencies]\nwidget={dependency}\n[dependencies]\nwidget.workspace=true\n"
            );
            let selected = inputs(&[
                ("Cargo.toml", "[workspace]\nmembers=['app']\n"),
                ("app/Cargo.toml", &app),
                ("foreign/Cargo.toml", &foreign),
                ("Cargo.lock", lock),
            ]);
            let result = cargo_file_discovery_rows_with_configuration(
                &physical,
                &physical,
                &selected,
                &config,
                &DependencyPackLimits::default(),
                None,
            );
            let row = declared(&result, "app/Cargo.toml", "foo", "normal");
            assert_eq!(
                values(row, "cargo.lock_association").next() == Some("exact"),
                exact,
                "{result:?}"
            );
            if !exact {
                assert_eq!(
                    values(row, "cargo.workspace_incomplete").next(),
                    Some("true")
                );
                assert!(!result.complete);
            }
        }
        let escaped = physical
            .parent()
            .unwrap()
            .join("outside")
            .to_string_lossy()
            .replace('\\', "/");
        for (dependency_path, cargo_root) in [
            (path.as_str(), Path::new("")),
            (escaped.as_str(), physical.as_path()),
        ] {
            let app = format!(
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nforeign={{path='{dependency_path}'}}\n"
            );
            let selected = inputs(&[
                ("Cargo.toml", "[workspace]\nmembers=['app']\n"),
                ("app/Cargo.toml", &app),
                (
                    "foreign/Cargo.toml",
                    "[package]\nname='foreign'\nversion='0.1.0'\n",
                ),
                ("Cargo.lock", lock),
            ]);
            let result = cargo_file_discovery_rows_with_configuration(
                &physical,
                cargo_root,
                &selected,
                &config,
                &DependencyPackLimits::default(),
                None,
            );
            let row = declared(&result, "app/Cargo.toml", "foreign", "normal");
            assert_ne!(values(row, "cargo.lock_association").next(), Some("exact"));
            assert!(values(row, "cargo.path_candidate").next().is_none());
        }
    }

    #[test]
    fn checked_member_edges_and_path_sources_preserve_lock_proofs() {
        let workspace = "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget='1'\n";
        let child =
            "[package]\nname='child'\nversion='0.1.0'\n[dependencies]\nwidget.workspace=true\n";
        let lock = format!(
            "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='{CRATES_IO}'\n"
        );
        for (path, contained) in [("../child", true), ("../../child", false)] {
            let app = format!(
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nchild={{path='{path}'}}\n"
            );
            let outcome = evidence(&[
                ("Cargo.toml", workspace),
                ("app/Cargo.toml", &app),
                ("child/Cargo.toml", child),
                ("Cargo.lock", &lock),
            ]);
            let inherited = declared(&outcome, "child/Cargo.toml", "widget", "normal");
            assert_eq!(
                values(inherited, "cargo.lock_association").next() == Some("exact"),
                contained
            );
            assert_eq!(
                inherited.evidence.package.as_ref().map(|p| p.name.as_str()),
                contained.then_some("widget")
            );
            let direct = declared(&outcome, "app/Cargo.toml", "child", "normal");
            assert_eq!(
                values(direct, "cargo.lock_association").next() == Some("exact"),
                contained
            );
            assert_eq!(
                values(direct, "cargo.path_candidate").next(),
                contained.then_some("child/Cargo.toml")
            );
            let shared = shared_file_evidence(
                &root(),
                outcome,
                0,
                &DependencyFileEvidenceLimits::default(),
            );
            let direct = shared
                .rows
                .iter()
                .find(|row| {
                    row.kind == DependencyEvidenceKind::Declared
                        && row.build_file == Path::new("app/Cargo.toml")
                })
                .unwrap();
            assert_eq!(direct.source.as_deref(), contained.then_some("path:child"));
            assert_eq!(direct.complete, contained);
            assert!(!direct.byte_range.is_empty());
            if !contained {
                assert!(!shared.gaps.is_empty());
                assert!(
                    !shared
                        .rows
                        .iter()
                        .any(|row| row.kind == DependencyEvidenceKind::Locked
                            && row.declared_by.is_some())
                );
            }
        }
    }

    #[test]
    fn checked_workspace_and_patch_paths_cannot_borrow_lock_authority() {
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.2.3'\n";
        for (pointer, patch, contained) in [
            ("..", "widget", true),
            ("../..", "widget", false),
            ("..", "../widget", false),
        ] {
            let workspace = format!(
                "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget='1'\n[patch.crates-io]\nwidget={{path='{patch}'}}\n"
            );
            let app = format!(
                "[package]\nname='app'\nversion='0.1.0'\nworkspace='{pointer}'\n[dependencies]\nwidget.workspace=true\n"
            );
            let outcome = evidence(&[
                ("Cargo.toml", &workspace),
                ("app/Cargo.toml", &app),
                (
                    "widget/Cargo.toml",
                    "[package]\nname='widget'\nversion='1.2.3'\n",
                ),
                ("Cargo.lock", lock),
            ]);
            let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
            assert_eq!(
                values(row, "cargo.lock_association").next() == Some("exact"),
                contained
            );
            assert_eq!(
                values(row, "cargo.path_candidate").next(),
                contained.then_some("widget/Cargo.toml")
            );
            if pointer == "../.." {
                assert!(row.evidence.package.is_none());
                assert!(values(row, "cargo.inherited_from").next().is_none());
            }
            if !contained {
                let shared = shared_file_evidence(
                    &root(),
                    outcome,
                    0,
                    &DependencyFileEvidenceLimits::default(),
                );
                assert!(!shared.gaps.is_empty());
                assert!(
                    !shared
                        .rows
                        .iter()
                        .any(|row| row.kind == DependencyEvidenceKind::Locked
                            && row.declared_by.is_some())
                );
            }
        }
    }

    #[test]
    fn rootless_membership_and_lock_paths_do_not_clamp_escape() {
        let lock = decode_cargo_lockfile("version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\n", Path::new("Cargo.lock")).unwrap();
        let locks = HashMap::from_iter([(PathBuf::new(), lock)]);
        let configuration =
            RustCargoConfiguration::from_files(Vec::new()).with_acquisition_complete(true);
        let child =
            RustCargoManifestDocument::from_source("[package]\nname='child'\nversion='0.1.0'\n")
                .unwrap();
        for (path, is_patch, contained) in [
            ("../child", false, true),
            ("../../child", false, false),
            ("child", true, true),
            ("../child", true, false),
        ] {
            let workspace = if is_patch {
                format!(
                    "[workspace]\nmembers=['app']\n[patch.crates-io]\nchild={{path='{path}'}}\n"
                )
            } else {
                "[workspace]\nmembers=['app']\n".to_owned()
            };
            let dependency = if is_patch {
                "'0.1'".to_owned()
            } else {
                format!("{{path='{path}'}}")
            };
            let app = RustCargoManifestDocument::from_source(&format!(
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nchild={dependency}\n"
            ))
            .unwrap();
            let manifests = HashMap::from_iter([
                (
                    PathBuf::new(),
                    RustCargoManifestDocument::from_source(&workspace).unwrap(),
                ),
                (PathBuf::from("app"), app.clone()),
                (PathBuf::from("child"), child.clone()),
            ]);
            if !is_patch {
                assert_eq!(
                    explicit_member(Path::new(""), Path::new(""), Path::new("child"), &manifests),
                    contained
                );
            }
            let raw = app.get("dependencies").unwrap().get("child").unwrap();
            let mut provenance = Vec::new();
            let requirement = VersionReq::parse("0.1").unwrap();
            let association = associate(
                Path::new(""),
                Path::new("app"),
                &app,
                "child",
                raw,
                raw,
                Path::new("app"),
                "child",
                is_patch.then_some(&requirement),
                true,
                Some(Path::new("")),
                &manifests,
                &locks,
                &configuration,
                &mut provenance,
            );
            assert_eq!(association == "exact", contained);
            assert_eq!(
                provenance
                    .iter()
                    .any(|item| item.key == "cargo.path_candidate"),
                contained
            );
        }
        let workspace =
            RustCargoManifestDocument::from_source("[workspace]\nmembers=['app']\n").unwrap();
        let escaped = RustCargoManifestDocument::from_source(
            "[package]\nname='child'\nversion='0.1.0'\nworkspace='../..'\n",
        )
        .unwrap();
        let manifests = HashMap::from_iter([
            (PathBuf::new(), workspace),
            (PathBuf::from("child"), escaped),
        ]);
        assert!(!explicit_member(
            Path::new(""),
            Path::new(""),
            Path::new("child"),
            &manifests
        ));
    }

    #[test]
    fn unresolved_path_preserves_lock_ambiguity() {
        let outcome = evidence(&[
            ("Cargo.toml", "[workspace]\nmembers=['app']\n"),
            (
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nchild={path='../../child'}\n",
            ),
            (
                "child/Cargo.toml",
                "[package]\nname='child'\nversion='0.1.0'\n",
            ),
            (
                "Cargo.lock",
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child 0.1.0', 'child 0.2.0']\n[[package]]\nname='child'\nversion='0.1.0'\n[[package]]\nname='child'\nversion='0.2.0'\n",
            ),
        ]);
        let row = declared(&outcome, "app/Cargo.toml", "child", "normal");
        assert_eq!(
            values(row, "cargo.lock_association").next(),
            Some("ambiguous")
        );
        assert_eq!(values(row, "cargo.lock_candidate").count(), 2);
        assert!(values(row, "cargo.path_candidate").next().is_none());
    }

    #[test]
    fn unresolved_dependency_path_base_cannot_prove_lock_association() {
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\n";
        for case in ["direct", "inherited", "manifest_patch"] {
            let root = match case {
                "inherited" => {
                    "[workspace]\nmembers=['app']\n[workspace.dependencies]\nchild={path='app/child',base='workspace'}\n"
                }
                "manifest_patch" => {
                    "[workspace]\nmembers=['app']\n[patch.crates-io]\nchild={path='app/child',base='workspace'}\n"
                }
                _ => "[workspace]\nmembers=['app']\n",
            };
            let dep = match case {
                "direct" => "child={path='child',base='workspace'}",
                "inherited" => "child.workspace=true",
                _ => "child='1'",
            };
            let app = format!("[package]\nname='app'\nversion='0.1.0'\n[dependencies]\n{dep}\n");
            let outcome = evidence(&[
                ("Cargo.toml", root),
                ("app/Cargo.toml", &app),
                (
                    "app/child/Cargo.toml",
                    "[package]\nname='child'\nversion='0.1.0'\n",
                ),
                ("Cargo.lock", lock),
            ]);
            let row = declared(&outcome, "app/Cargo.toml", "child", "normal");
            assert_ne!(
                values(row, "cargo.lock_association").next(),
                Some("exact"),
                "{case}"
            );
            assert!(
                values(row, "cargo.path_candidate").next().is_none(),
                "{case}"
            );
        }
    }

    #[test]
    fn absolute_path_identity_requires_a_physical_root() {
        let absolute = root().join("child");
        let app = format!(
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nchild={{path='{}'}}\n",
            absolute.to_string_lossy().replace('\\', "/")
        );
        let files = [
            ("Cargo.toml", "[workspace]\nmembers=['app']\n"),
            ("app/Cargo.toml", app.as_str()),
            (
                "child/Cargo.toml",
                "[package]\nname='child'\nversion='0.1.0'\n",
            ),
            (
                "Cargo.lock",
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['child']\n[[package]]\nname='child'\nversion='0.1.0'\n",
            ),
        ];
        for project_root in [PathBuf::new(), root()] {
            // ProjectFile requires an absolute root; vary the projection root only.
            let outcome = evidence(&files);
            let shared = shared_file_evidence(
                &project_root,
                outcome,
                0,
                &DependencyFileEvidenceLimits::default(),
            );
            let row = shared
                .rows
                .iter()
                .find(|row| {
                    row.kind == DependencyEvidenceKind::Declared
                        && row.build_file == Path::new("app/Cargo.toml")
                })
                .unwrap();
            assert_eq!(
                row.source.as_deref(),
                project_root.is_absolute().then_some("path:child")
            );
        }
    }

    #[test]
    fn renamed_inherited_conditional_scopes_and_exact_sources_remain_distinct() {
        let outcome = evidence(&fixture());
        assert!(outcome.complete, "{outcome:?}");
        let alias = declared(&outcome, "alpha/Cargo.toml", "renamed", "normal");
        assert_eq!(alias.evidence.package.as_ref().unwrap().name, "widget");
        assert_eq!(alias.evidence.package.as_ref().unwrap().version, None);
        assert_eq!(
            values(alias, "cargo.version_requirement").collect::<Vec<_>>(),
            ["1"]
        );
        assert_eq!(
            values(alias, "cargo.requested_feature").collect::<Vec<_>>(),
            ["fast", "serde"]
        );
        assert_eq!(
            values(alias, "cargo.optional").collect::<Vec<_>>(),
            ["true"]
        );
        assert_eq!(
            values(alias, "cargo.default_features").collect::<Vec<_>>(),
            ["false"]
        );
        assert_eq!(
            values(alias, "cargo.lock_association").collect::<Vec<_>>(),
            ["exact"]
        );
        assert_eq!(alias.scope, DependencyScope::Compile);
        assert_eq!(
            values(alias, "cargo.inherited_from").collect::<Vec<_>>(),
            ["Cargo.toml"]
        );
        assert!(values(alias, "evidence.start_byte").next().is_some());
        assert!(values(alias, "cargo.inherited_start_byte").next().is_some());
        assert!(
            values(alias, "cargo.feature_declaration.default")
                .next()
                .is_some()
        );
        let dev = declared(&outcome, "alpha/Cargo.toml", "widget", "dev");
        let beta = declared(&outcome, "beta/Cargo.toml", "widget", "normal");
        assert_eq!(dev.scope, DependencyScope::Test);
        assert_ne!(alias.declared_by, beta.declared_by);
        assert_ne!(
            values(alias, "cargo.lock_candidate").next(),
            values(beta, "cargo.lock_candidate").next()
        );
        assert_eq!(
            values(dev, "cargo.lock_candidate").next(),
            values(beta, "cargo.lock_candidate").next()
        );
        assert_eq!(
            values(
                declared(&outcome, "alpha/Cargo.toml", "helper", "build"),
                "cargo.dependency_kind"
            )
            .next(),
            Some("build")
        );
        let conditional = declared(&outcome, "alpha/Cargo.toml", "conditional", "normal");
        assert_eq!(
            values(conditional, "cargo.target_condition").next(),
            Some("cfg(windows)")
        );
        assert_eq!(
            values(conditional, "cargo.activation").next(),
            Some("unresolved")
        );
        assert!(
            outcome
                .dependencies
                .iter()
                .all(|row| row.artifacts.is_empty()
                    && row.evidence.target.is_none()
                    && row.evidence.configuration.is_none())
        );
        let locks = outcome
            .dependencies
            .iter()
            .filter(|row| values(row, "evidence.kind").any(|value| value == "locked"))
            .collect::<Vec<_>>();
        let widgets = locks
            .iter()
            .filter(|row| row.evidence.package.as_ref().unwrap().name == "widget")
            .collect::<Vec<_>>();
        assert_eq!(widgets.len(), 3);
        assert_eq!(
            widgets
                .iter()
                .map(|row| &row.id)
                .collect::<HashSet<_>>()
                .len(),
            3
        );
        assert!(
            locks
                .iter()
                .all(|row| row.declared_by.is_none() && row.scope == DependencyScope::Unknown)
        );
        assert!(
            locks
                .iter()
                .any(|row| values(row, "cargo.git_revision").next() == Some("abcdef"))
        );
    }

    #[test]
    fn string_inheritance_and_supported_path_patch_reuse_cargo_routes() {
        let outcome = evidence(&fixture());
        let single = declared(&outcome, "alpha/Cargo.toml", "single", "normal");
        assert_eq!(
            values(single, "cargo.version_requirement").next(),
            Some("1")
        );
        assert_eq!(
            values(single, "cargo.lock_association").next(),
            Some("exact")
        );
        let patched = declared(&outcome, "alpha/Cargo.toml", "patched", "normal");
        assert_eq!(
            values(patched, "cargo.path_candidate").next(),
            Some("patched/Cargo.toml")
        );
        assert_eq!(
            values(patched, "cargo.lock_association").next(),
            Some("exact")
        );
    }

    #[test]
    fn owner_references_do_not_pick_one_of_two_compatible_versions() {
        let alpha = ALPHA.replace("version = \"1\", optional", "version = \"*\", optional");
        let mut files = fixture();
        files[1].1 = &alpha;
        let outcome = evidence(&files);
        let row = declared(&outcome, "alpha/Cargo.toml", "conditional", "normal");
        assert_eq!(
            values(row, "cargo.lock_association").next(),
            Some("ambiguous")
        );
        assert_eq!(values(row, "cargo.lock_candidate").count(), 2);
        assert!(!outcome.complete);
    }

    #[test]
    fn config_key_classification_controls_lock_association() {
        for (config, exact) in [
            ("[build]\ntarget='x86_64-unknown-linux-gnu'", true),
            ("[source.crates-io]\nreplace-with='local'", false),
            (
                "[patch.crates-io]\nwidget={git='https://git.example/replacement'}",
                false,
            ),
            ("[unknown]\nsetting=true", false),
            ("[build invalid", false),
        ] {
            let mut files = fixture();
            files.push((".cargo/config.toml", config));
            let outcome = evidence(&files);
            assert_eq!(
                values(
                    declared(&outcome, "alpha/Cargo.toml", "renamed", "normal"),
                    "cargo.lock_association"
                )
                .next()
                    == Some("exact"),
                exact,
                "{config}"
            );
        }
    }

    #[test]
    fn unsupported_registry_patch_config_and_missing_lock_stay_unresolved() {
        for replacement in [
            "registry = 'company'",
            "git = 'https://git.example/widget'",
            "path = '../missing'",
        ] {
            let alpha = format!(
                "[package]\nname='alpha'\nversion='0.1.0'\n[dependencies]\nwidget={{ version='1', {replacement} }}\n"
            );
            let outcome = evidence(&[
                ("Cargo.toml", WORKSPACE),
                ("alpha/Cargo.toml", &alpha),
                ("beta/Cargo.toml", BETA),
                ("Cargo.lock", LOCK),
            ]);
            assert!(!outcome.complete);
            assert_ne!(
                values(
                    declared(&outcome, "alpha/Cargo.toml", "widget", "normal"),
                    "cargo.lock_association"
                )
                .next(),
                Some("exact")
            );
        }
        let mut files = fixture();
        files.push((
            ".cargo/config.toml",
            "[patch.crates-io]\nwidget={git='https://git.example/replacement'}\n",
        ));
        let configured = evidence(&files);
        assert!(
            configured
                .diagnostics
                .iter()
                .any(|entry| entry.code == "rust.configuration.unresolved")
        );
        assert!(
            configured
                .dependencies
                .iter()
                .filter(|row| row.declared_by.is_some())
                .all(|row| values(row, "cargo.lock_association").next() != Some("exact"))
        );
        files.retain(|(path, _)| *path != "Cargo.lock");
        let missing = evidence(&files);
        assert!(!missing.complete);
        assert!(
            missing.dependencies.iter().all(|row| row
                .evidence
                .package
                .as_ref()
                .unwrap()
                .version
                .is_none())
        );
    }

    #[test]
    fn git_revision_and_unsupported_patch_replacement_are_explicit() {
        let manifest = "[package]\nname='alpha'\nversion='0.1.0'\n[dependencies]\nrenamed={package='widget',git='https://git.example/widget',rev='abcdef',version='1'}";
        let lock = "version=4\n[[package]]\nname='alpha'\nversion='0.1.0'\ndependencies=['widget 1.2.3 (git+https://git.example/widget?rev=abcdef#abcdef0123456789)']\n[[package]]\nname='widget'\nversion='1.2.3'\nsource='git+https://git.example/widget?rev=abcdef#abcdef0123456789'";
        let result = evidence(&[("Cargo.toml", manifest), ("Cargo.lock", lock)]);
        assert!(result.complete, "{result:?}");
        let declaration = declared(&result, "Cargo.toml", "renamed", "normal");
        assert_eq!(
            values(declaration, "cargo.lock_association").next(),
            Some("exact")
        );
        assert!(
            result
                .dependencies
                .iter()
                .any(|row| values(row, "cargo.git_revision").next() == Some("abcdef0123456789"))
        );
        for workspace in [
            WORKSPACE.replace(
                "path = \"patched\"",
                "git = \"https://git.example/patched\"",
            ),
            format!("{WORKSPACE}\n[replace]\n'patched:3.2.1'={{path='patched'}}\n"),
        ] {
            let mut files = fixture();
            files[0].1 = &workspace;
            let result = evidence(&files);
            assert!(!result.complete);
            let patched = declared(&result, "alpha/Cargo.toml", "patched", "normal");
            assert_ne!(
                values(patched, "cargo.lock_association").next(),
                Some("exact")
            );
        }
    }

    #[test]
    fn excluded_literal_member_cannot_use_stale_member_lock() {
        let app = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nfoo='1'\n";
        let lock = |version: &str| {
            format!(
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='{version}'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n"
            )
        };
        let root_lock = lock("1.0.0");
        let stale_lock = lock("1.1.0");
        for (members, exact) in [
            ("['app']", false),
            ("['./app']", false),
            ("['a*','app']", false),
            ("['a*']", true),
        ] {
            let root = format!("[workspace]\nmembers={members}\nexclude=['app']\n");
            let outcome = evidence(&[
                ("Cargo.toml", &root),
                ("app/Cargo.toml", app),
                ("Cargo.lock", &root_lock),
                ("app/Cargo.lock", &stale_lock),
            ]);
            let row = declared(&outcome, "app/Cargo.toml", "foo", "normal");
            // Baseline membership leaves the excluded literal unresolved; do
            // not promote the stale member lock to exact authority. Cargo uses
            // the member lock only for the glob-only exclusion control.
            assert_eq!(
                values(row, "cargo.lock_association").next() == Some("exact"),
                exact,
                "members={members}: {outcome:?}"
            );
            if exact {
                assert_eq!(
                    values(row, "cargo.workspace_manifest").next(),
                    Some("app/Cargo.toml")
                );
            } else {
                assert!(values(row, "cargo.lock_candidate").next().is_none());
            }
        }
    }

    #[test]
    fn excluded_package_uses_its_own_invocation_and_lock() {
        let member = "[package]\nname='member'\nversion='0.1.0'\n[dependencies]\nbroken.workspace=true\nfoo='1'\n";
        let excluded = "[package]\nname='excluded'\nversion='0.1.0'\n[dependencies]\nfoo='1'\n";
        let lock = |owner: &str, version: &str| {
            format!(
                "version=4\n[[package]]\nname='{owner}'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='{version}'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n"
            )
        };
        let owner_lock = lock("member", "1.0.0");
        let excluded_lock = lock("excluded", "1.1.0");
        for (entry, excluded_exact) in [("{}", true), ("{version='1', optional=true}", false)] {
            let workspace = format!(
                "[workspace]\nmembers=['member']\nexclude=['excluded']\n[workspace.dependencies]\nbroken={entry}\nstolen='1'\n"
            );
            let outcome = evidence(&[
                ("Cargo.toml", &workspace),
                ("member/Cargo.toml", member),
                ("excluded/Cargo.toml", excluded),
                ("Cargo.lock", &owner_lock),
                ("excluded/Cargo.lock", &excluded_lock),
            ]);
            let member_row = declared(&outcome, "member/Cargo.toml", "foo", "normal");
            let excluded_row = declared(&outcome, "excluded/Cargo.toml", "foo", "normal");

            assert_ne!(
                values(member_row, "cargo.lock_association").next(),
                Some("exact")
            );
            assert_eq!(
                values(excluded_row, "cargo.lock_association").next() == Some("exact"),
                excluded_exact,
                "{outcome:?}"
            );
            if excluded_exact {
                assert_eq!(
                    values(excluded_row, "cargo.workspace_manifest").next(),
                    Some("excluded/Cargo.toml")
                );
                assert!(
                    values(excluded_row, "cargo.lock_candidate")
                        .next()
                        .is_some()
                );
                assert!(
                    values(excluded_row, "cargo.workspace_incomplete")
                        .next()
                        .is_none()
                );
            }
            assert!(!outcome.complete);
            let bad_excluded = format!("{excluded}stolen.workspace=true\n");
            let inherited = evidence(&[
                ("Cargo.toml", &workspace),
                ("member/Cargo.toml", member),
                ("excluded/Cargo.toml", &bad_excluded),
                ("Cargo.lock", &owner_lock),
                ("excluded/Cargo.lock", &excluded_lock),
            ]);
            let stolen = declared(&inherited, "excluded/Cargo.toml", "stolen", "normal");
            assert!(stolen.evidence.package.is_none());
            assert!(values(stolen, "cargo.inherited_from").next().is_none());
            assert_ne!(
                values(stolen, "cargo.lock_association").next(),
                Some("exact")
            );
        }
    }

    #[test]
    fn reached_valid_package_ignores_its_unrelated_invalid_workspace_sibling() {
        let ws = "[workspace]\nmembers=['app']\n";
        let app = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nforeign={path='../../foreign/good'}\nfoo='1'\n";
        let foreign = "[workspace]\nmembers=['good','bad']\n[workspace.dependencies]\nwidget={}\n";
        let good = "[package]\nname='foreign'\nversion='0.1.0'\n";
        let bad = "[package]\nname='bad'\nversion='0.1.0'\n[dependencies]\nwidget.workspace=true\n";
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n";
        let outcome = evidence(&[
            ("ws/Cargo.toml", ws),
            ("ws/app/Cargo.toml", app),
            ("foreign/Cargo.toml", foreign),
            ("foreign/good/Cargo.toml", good),
            ("foreign/bad/Cargo.toml", bad),
            ("ws/Cargo.lock", lock),
        ]);
        let row = declared(&outcome, "ws/app/Cargo.toml", "foo", "normal");
        assert_eq!(
            values(row, "cargo.lock_association").next(),
            Some("exact"),
            "{outcome:?}"
        );
        assert!(values(row, "cargo.workspace_incomplete").next().is_none());
        assert!(!outcome.complete);
    }

    #[test]
    fn reached_invalid_workspace_withholds_invocation_lock_authority() {
        let root_manifest = "[workspace]\nmembers=['app']\n";
        let app = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nforeign={path='../../foreign'}\nfoo='1'\n";
        let foreign = |entry: &str| {
            format!(
                "[package]\nname='foreign'\nversion='0.1.0'\n[workspace]\n[workspace.dependencies]\nwidget={entry}\n[dependencies]\nwidget.workspace=true\n"
            )
        };
        let other =
            "[package]\nname='other'\nversion='0.1.0'\n[workspace]\n[dependencies]\nfoo='1'\n";
        let lock = |owner: &str| {
            format!(
                "version=4\n[[package]]\nname='{owner}'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\nsource='registry+https://github.com/rust-lang/crates.io-index'\n"
            )
        };
        let app_lock = lock("app");
        let other_lock = lock("other");
        for (entry, invalid) in [("{}", true), ("'1'", false)] {
            let foreign_manifest = foreign(entry);
            let outcome = evidence(&[
                ("ws/Cargo.toml", root_manifest),
                ("ws/app/Cargo.toml", app),
                ("foreign/Cargo.toml", &foreign_manifest),
                ("other/Cargo.toml", other),
                ("ws/Cargo.lock", &app_lock),
                ("other/Cargo.lock", &other_lock),
            ]);
            let app_row = declared(&outcome, "ws/app/Cargo.toml", "foo", "normal");
            let other_row = declared(&outcome, "other/Cargo.toml", "foo", "normal");
            assert_eq!(
                values(app_row, "cargo.lock_association").next() == Some("exact"),
                !invalid,
                "{outcome:?}"
            );
            assert_eq!(
                values(other_row, "cargo.lock_association").next(),
                Some("exact"),
                "{outcome:?}"
            );
            if invalid {
                assert_eq!(
                    values(app_row, "cargo.workspace_incomplete").next(),
                    Some("true")
                );
                assert!(!outcome.complete);
            }
        }
    }

    #[test]
    fn effective_patch_failure_withholds_static_lock_authority() {
        let files = [
            (
                "ws/Cargo.toml",
                "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget={}\n[patch.crates-io]\nfoo={path='bad'}\n",
            ),
            (
                "ws/app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nfoo='1'\n",
            ),
            (
                "ws/bad/Cargo.toml",
                "[package]\nname='foo'\nversion='1.0.0'\n[dependencies]\nwidget.workspace=true\n",
            ),
            (
                "ws/good/Cargo.toml",
                "[package]\nname='foo'\nversion='1.0.0'\n",
            ),
            (
                "ws/Cargo.lock",
                "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['foo']\n[[package]]\nname='foo'\nversion='1.0.0'\n",
            ),
        ];
        for (entry, expect_failure) in [
            ("path='bad'", true),
            ("path='good'", false),
            ("path='good',base='workspace'", true),
        ] {
            let document = RustCargoConfigDocument::from_source_bytes(
                format!("[patch.crates-io]\nfoo={{{entry}}}\n").as_bytes(),
            )
            .unwrap();
            let configuration = RustCargoConfiguration::from_files([(
                PathBuf::from("ws/.cargo/config.toml"),
                document,
            )])
            .with_acquisition_complete(true);
            let result = cargo_file_discovery_rows_with_configuration(
                &root(),
                &root(),
                &inputs(&files),
                &configuration,
                &DependencyPackLimits::default(),
                None,
            );
            let row = declared(&result, "ws/app/Cargo.toml", "foo", "normal");
            assert_eq!(
                values(row, "cargo.workspace_incomplete").next().is_some(),
                expect_failure
            );
            if expect_failure {
                assert_ne!(values(row, "cargo.lock_association").next(), Some("exact"));
                assert!(!result.complete);
            }
        }
    }

    #[test]
    fn invalid_inherited_sibling_prevents_workspace_lock_authority() {
        let workspace =
            "[workspace]\nmembers=['app','bad']\n[workspace.dependencies]\nwidget='1'\nbroken={}\n";
        let app = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget.workspace=true\n";
        let bad =
            "[package]\nname='bad'\nversion='0.1.0'\n[build-dependencies]\nbroken.workspace=true\n";
        let lock = "version=4\n[[package]]\nname='app'\nversion='0.1.0'\ndependencies=['widget']\n[[package]]\nname='widget'\nversion='1.0.0'\n";
        let outcome = evidence(&[
            ("Cargo.toml", workspace),
            ("app/Cargo.toml", app),
            ("bad/Cargo.toml", bad),
            ("Cargo.lock", lock),
        ]);
        assert!(!outcome.complete);
        let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
        assert_ne!(values(row, "cargo.lock_association").next(), Some("exact"));
        assert_eq!(
            values(row, "cargo.workspace_incomplete").next(),
            Some("true")
        );
    }

    #[test]
    fn workspace_dependency_validation_is_staged_and_defaults_follow_edition() {
        for entry in [
            "optional=false, workspace='ignored'",
            "version='1', workspace=7",
        ] {
            let source = format!("[workspace]\n[workspace.dependencies]\nunused={{{entry}}}\n");
            let doc = RustCargoManifestDocument::from_source(&source).unwrap();
            assert!(validate_manifest(&doc).is_ok(), "{source}");
        }
        let bad = RustCargoManifestDocument::from_source(
            "[workspace]\n[workspace.dependencies]\nbad={version='1', optional=true}\n",
        )
        .unwrap();
        assert!(validate_manifest(&bad).is_err());

        for (edition, expected) in [("2021", "true"), ("2024", "false")] {
            let workspace = "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget={version='1', default-features=true}\n";
            let member = format!(
                "[package]\nname='app'\nversion='0.1.0'\nedition='{edition}'\n[dependencies]\nwidget={{workspace=true,default-features=false}}\n"
            );
            let outcome = evidence(&[("Cargo.toml", workspace), ("app/Cargo.toml", &member)]);
            let row = declared(&outcome, "app/Cargo.toml", "widget", "normal");
            assert_eq!(values(row, "cargo.default_features").next(), Some(expected));
        }
    }

    #[test]
    fn malformed_shapes_and_versions_never_become_complete_empty_evidence() {
        for source in [
            "[",
            "dependencies = false",
            "[dependencies]\nbroken=7",
            "[dependencies]\nbroken={version='1',features=[true]}",
            "[features]\nfoo=false",
            "[package]\nname=17",
        ] {
            let outcome = evidence(&[("Cargo.toml", source)]);
            assert!(!outcome.complete, "{source}: {outcome:?}");
            assert!(!outcome.diagnostics.is_empty());
        }
        for source in [
            "version=1",
            "version=4\n[[package]]\nname='widget'\nversion='garbage'",
            "version=4\n[[package]]\nname='widget'\nversion='1.0.0'\ndependencies=[false]",
        ] {
            let outcome = evidence(&[
                ("Cargo.toml", "[package]\nname='empty'\nversion='0.1.0'"),
                ("Cargo.lock", source),
            ]);
            assert!(!outcome.complete, "{outcome:?}");
        }
    }
    #[test]
    fn legacy_config_precedence_ignores_malformed_modern_input() {
        let selected = inputs(&[
            (
                ".cargo/config",
                "[build]\ntarget='x86_64-unknown-linux-gnu'",
            ),
            (".cargo/config.toml", "[invalid"),
        ]);
        let configuration = selected_cargo_configuration(&selected).with_acquisition_complete(true);
        assert_eq!(
            configuration.stdlib_build_mode(Path::new("")),
            brokk_bifrost_rust::cargo_config::RustStdlibBuildMode::Prebuilt
        );
        assert_eq!(
            configuration.source_effect(Path::new("")),
            RustCargoConfigSourceEffect::Preserves
        );
    }

    #[test]
    fn stdlib_build_mode_conditions_preserve_prebuilt_rows_and_type_unknown() {
        let manifest = "[package]\nname='app'\nversion='0.1.0'";
        for (config, complete, expected) in [
            ("", true, None),
            ("[unstable]\nbuild-std=['std']", true, Some("build_std")),
            ("", false, Some("unknown")),
            ("[unstable]\nbuild-std=false", true, Some("unknown")),
        ] {
            let selected = inputs(&[("Cargo.toml", manifest), (".cargo/config.toml", config)]);
            let configuration =
                selected_cargo_configuration(&selected).with_acquisition_complete(complete);
            let mut result = DependencyFileEvidence::default();
            push_rust_toolchain_evidence(
                &root(),
                &selected,
                &configuration,
                Default::default(),
                &DependencyFileEvidenceLimits::default(),
                &mut result,
            );
            assert!(!result.rows.is_empty());
            for row in result.rows {
                assert_eq!(
                    row.conditions
                        .iter()
                        .find(|condition| condition.kind == "rust.stdlib_build_mode")
                        .map(|condition| condition.value.as_str()),
                    expected
                );
            }
        }
    }

    #[test]
    fn snapshot_replacement_and_fresh_projection_are_equivalent() {
        let mut selected = inputs(&fixture());
        let original =
            cargo_file_discovery_rows(&root(), &selected, &DependencyPackLimits::default(), None);
        selected.push((
            ProjectFile::new(root(), PathBuf::from("alpha/src/lib.rs")),
            ProjectSourceSnapshot::disk("pub fn unrelated() {}"),
        ));
        assert_eq!(
            original,
            cargo_file_discovery_rows(&root(), &selected, &DependencyPackLimits::default(), None)
        );
        let changed = LOCK.replace("1.2.3", "1.4.0");
        selected[4].1 = ProjectSourceSnapshot::disk(changed.as_str());
        let incremental =
            cargo_file_discovery_rows(&root(), &selected, &DependencyPackLimits::default(), None);
        let mut fresh = fixture();
        fresh[4].1 = &changed;
        assert_eq!(incremental, evidence(&fresh));
        assert_ne!(incremental, original);
        let previous = original
            .dependencies
            .iter()
            .find(|row| row.declared_by.is_some())
            .unwrap();
        assert!(
            incremental
                .dependencies
                .iter()
                .any(|row| row.id == previous.id)
        );
    }

    #[test]
    fn missing_recorded_config_view_cannot_certify_lock_association() {
        let selected = inputs(&fixture());
        let result = rust_file_dependency_evidence(
            &root(),
            &selected,
            &DependencyFileEvidenceLimits::default(),
            None,
        );
        assert!(
            result
                .rows
                .iter()
                .filter(|row| row.ecosystem
                    == crate::analyzer::rust::toolchain_evidence::RUST_TOOLCHAIN_ECOSYSTEM)
                .all(|row| row
                    .conditions
                    .iter()
                    .any(|condition| condition.kind == "rust.stdlib_build_mode"
                        && condition.value == "unknown"))
        );
        assert!(!result.complete());
        assert!(result.rows.iter().all(|row| {
            !row.conditions.iter().any(|condition| {
                condition.kind == "cargo.lock_association" && condition.value == "exact"
            })
        }));
    }

    #[test]
    fn shared_contract_associates_only_proven_lock_instances_with_members() {
        let selected = inputs(&fixture());
        let configuration = selected_cargo_configuration(&selected).with_acquisition_complete(true);
        let result = rust_file_dependency_evidence_with_config_view(
            &root(),
            &selected,
            &configuration,
            Default::default(),
            &DependencyFileEvidenceLimits::default(),
            None,
        );
        assert!(result.complete(), "{result:?}");
        let alpha_owner = member_entity(Path::new("alpha")).unwrap().id().to_string();
        let beta_owner = member_entity(Path::new("beta")).unwrap().id().to_string();
        // This is the data predicate a synthetic affected-version policy
        // consumes; it makes no runtime/advisory-exploitability claim.
        let affected = result
            .rows
            .iter()
            .filter(|row| {
                row.kind == DependencyEvidenceKind::Locked
                    && row.package == "widget"
                    && row.exact_version.as_deref() == Some("1.2.3")
                    && row.source.as_deref() == Some(CRATES_IO)
                    && row.declared_by.as_deref() == Some(alpha_owner.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            affected.len(),
            2,
            "normal and conditional declarations remain separate"
        );
        assert!(
            result
                .rows
                .iter()
                .any(|row| row.kind == DependencyEvidenceKind::Locked
                    && row.package == "widget"
                    && row.exact_version.as_deref() == Some("1.2.3")
                    && row.source.as_deref() == Some("registry+https://other.example/index")
                    && row.declared_by.is_none())
        );
        assert!(
            !result
                .rows
                .iter()
                .any(|row| row.kind == DependencyEvidenceKind::Locked
                    && row.package == "widget"
                    && row.exact_version.as_deref() == Some("1.2.3")
                    && row.declared_by.as_deref() == Some(beta_owner.as_str()))
        );
        assert!(
            result
                .rows
                .iter()
                .filter(
                    |row| row.kind == DependencyEvidenceKind::Locked && row.package == "lock-only"
                )
                .all(|row| row.declared_by.is_none())
        );
        assert!(
            result
                .rows
                .iter()
                .all(|row| row.byte_range.end > row.byte_range.start
                    && row.source_digest.len() == 40)
        );
    }

    #[test]
    fn duplicate_snapshots_and_missing_members_are_explicit() {
        let mut selected = inputs(&fixture());
        selected.push(selected[0].clone());
        let duplicate =
            cargo_file_discovery_rows(&root(), &selected, &DependencyPackLimits::default(), None);
        assert!(!duplicate.complete);
        assert!(
            duplicate
                .diagnostics
                .iter()
                .any(|entry| entry.code == "rust.files.duplicate_snapshot")
        );
        let mut files = fixture();
        files.retain(|(path, _)| *path != "beta/Cargo.toml");
        let missing = evidence(&files);
        assert!(!missing.complete);
        assert!(
            missing
                .diagnostics
                .iter()
                .any(|entry| entry.code == "rust.workspace.missing_member")
        );
    }

    #[test]
    fn limits_cancellation_and_suppressed_errors_preserve_incompleteness() {
        let selected = inputs(&fixture());
        let limits = DependencyPackLimits {
            max_dependencies: 2,
            max_diagnostics: 0,
            ..DependencyPackLimits::default()
        };
        let outcome = cargo_file_discovery_rows(&root(), &selected, &limits, None);
        assert!(!outcome.complete);
        assert!(outcome.dependencies.len() <= 2);
        assert!(outcome.suppressed_diagnostics.errors > 0);
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let cancelled = cargo_file_discovery_rows(
            &root(),
            &selected,
            &DependencyPackLimits::default(),
            Some(&cancellation),
        );
        assert!(cancelled.cancelled && !cancelled.complete);
        let limits = DependencyPackLimits {
            max_total_artifact_bytes: 8,
            ..DependencyPackLimits::default()
        };
        assert!(!cargo_file_discovery_rows(&root(), &selected, &limits, None).complete);
    }
    #[test]
    fn locked_boundary_scope_includes_all_member_dependency_kinds_and_targets() {
        // #14012 tracks context-aware boundary scoping for both exact locked
        // dependencies and unlocked declarations. This is the existing scope
        // the declaration carrier must match, not a target-availability proof.
        let lock = format!(
            "version = 4\n[[package]]\nname = 'a'\nversion = '0.1.0'\ndependencies = ['normaldep', 'devdep', 'builddep', 'targetdep']\n[[package]]\nname = 'b'\nversion = '0.1.0'\ndependencies = ['memberdep']\n{}",
            ["normaldep", "devdep", "builddep", "targetdep", "memberdep"]
                .map(|name| format!(
                    "[[package]]\nname = '{name}'\nversion = '1.0.0'\nsource = '{CRATES_IO}'\n"
                ))
                .join("")
        );
        let outcome = evidence(&[
            ("Cargo.toml", "[workspace]\nmembers = ['a', 'b']\n"),
            (
                "a/Cargo.toml",
                "[package]\nname = 'a'\nversion = '0.1.0'\n[dependencies]\nnormaldep = '1'\n[dev-dependencies]\ndevdep = '1'\n[build-dependencies]\nbuilddep = '1'\n[target.'cfg(windows)'.dependencies]\ntargetdep = '1'\n",
            ),
            (
                "b/Cargo.toml",
                "[package]\nname = 'b'\nversion = '0.1.0'\n[dependencies]\nmemberdep = '1'\n",
            ),
            ("Cargo.lock", &lock),
        ]);
        let declaration_ids = outcome
            .dependencies
            .iter()
            .filter(|row| values(row, "evidence.kind").any(|kind| kind == "declared"))
            .map(|row| row.id.clone())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(declaration_ids.len(), 5);
        let (locked, diagnostics, cancelled, _) = cargo_lock_activation_rows_from_outcome(outcome);
        assert!(!cancelled);
        assert!(diagnostics.is_empty(), "{diagnostics:#?}");
        assert_eq!(
            locked.len(),
            5,
            "no member, kind or target is filtered: {locked:#?}"
        );
        assert_eq!(
            locked
                .iter()
                .flat_map(|row| values(row, "cargo.declaration").map(str::to_owned))
                .collect::<std::collections::BTreeSet<_>>(),
            declaration_ids
        );
        let retained = crate::analyzer::semantic_model::DependencyDiscoveryEvidence::from_outcome(
            &DependencyDiscoveryOutcome::complete(locked),
        );
        for root in ["normaldep", "devdep", "builddep", "targetdep", "memberdep"] {
            assert!(
                retained.declares_module_path(root),
                "#14012: locked roots are currently global: {root}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18373: unresolved Cargo configuration erased another owner's ambiguous lock blockers"
    )]
    fn unresolved_owner_preserves_other_owners_ambiguous_candidates() {
        let alpha = "[package]\nname='alpha'\nversion='0.1.0'\n[dependencies]\nwidget='*'\n";
        let beta = alpha.replace("alpha", "beta");
        let lock = LOCK.replace(
            "name = \"beta\"\nversion = \"0.1.0\"\ndependencies = [\"widget 2.3.4 (registry+https://github.com/rust-lang/crates.io-index)\"]",
            "name = \"beta\"\nversion = \"0.1.0\"\ndependencies = [\"widget 1.2.3 (registry+https://github.com/rust-lang/crates.io-index)\", \"widget 2.3.4 (registry+https://github.com/rust-lang/crates.io-index)\"]",
        );
        let outcome = evidence(&[
            ("alpha/Cargo.toml", alpha),
            ("beta/Cargo.toml", &beta),
            ("alpha/Cargo.lock", &lock),
            ("beta/Cargo.lock", &lock),
            (
                "alpha/.cargo/config.toml",
                "[source.crates-io]\nreplace-with='private'\n",
            ),
        ]);
        let beta_row = declared(&outcome, "beta/Cargo.toml", "widget", "normal");
        assert_eq!(
            values(beta_row, "cargo.lock_association").next(),
            Some("ambiguous")
        );
        assert_eq!(values(beta_row, "cargo.lock_candidate").count(), 2);
        let (rows, diagnostics, _, ambiguous) = cargo_lock_activation_rows_from_outcome(outcome);
        assert!(rows.is_empty());
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == "rust.lockfile.unresolved_configuration_activation")
        );
        let mut configured = vec![ResolvedDependency::undeclared_scope(
            "configured".into(),
            activation("widget", Some(Version::new(1, 2, 3))),
            Vec::new(),
            Vec::new(),
        )];
        brokk_bifrost_analysis::analyzer::dependency_support::block_ambiguous_packages(
            &mut configured,
            "cargo",
            &ambiguous,
        );
        assert!(
            configured[0].evidence.authored_block.is_some(),
            "{ambiguous:?}"
        );
    }

    #[test]
    fn unresolved_owner_cannot_borrow_another_workspaces_exact_package_model() {
        let alpha = "[package]\nname='alpha'\nversion='0.1.0'\n[dependencies]\nwidget='=1.2.3'\n";
        let beta = alpha.replace("alpha", "beta");
        let lock = LOCK.replace(
            "name = \"beta\"\nversion = \"0.1.0\"\ndependencies = [\"widget 2.3.4",
            "name = \"beta\"\nversion = \"0.1.0\"\ndependencies = [\"widget 1.2.3",
        );
        let outcome = evidence(&[
            ("alpha/Cargo.toml", alpha),
            ("beta/Cargo.toml", &beta),
            ("alpha/Cargo.lock", &lock),
            ("beta/Cargo.lock", &lock),
            (
                "alpha/.cargo/config.toml",
                "[source.crates-io]\nreplace-with='private'\n",
            ),
        ]);
        assert_eq!(
            values(
                declared(&outcome, "beta/Cargo.toml", "widget", "normal"),
                "cargo.lock_association"
            )
            .next(),
            Some("exact")
        );
        let (activation, diagnostics, _, _) = cargo_lock_activation_rows_from_outcome(outcome);
        assert!(activation.is_empty());
        assert!(diagnostics.iter().any(
            |diagnostic| diagnostic.code == "rust.lockfile.unresolved_configuration_activation"
        ));
    }
}

#[cfg(test)]
mod selected_cargo_activation_barrier_tests {
    use super::*;
    use crate::analyzer::rust::dependency_discovery::SelectedRustActivationBarriers;
    use brokk_bifrost_analysis::analyzer::store::UnavailableConfigurationCause;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;

    struct PathCap {
        path: &'static str,
        cap: usize,
    }
    impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for PathCap {
        fn configuration_input_max_bytes(&self, path: &Path) -> Option<usize> {
            (path == Path::new(self.path)).then_some(self.cap)
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22308: capture caps must follow each Cargo path")]
    fn r2_per_path_caps_reject_only_the_matching_manifest() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("member")).unwrap();
        for path in ["Cargo.toml", "member/Cargo.toml"] {
            std::fs::write(
                root.path().join(path),
                "[package]\nname='x'\nversion='0.1.0'\n",
            )
            .unwrap();
        }
        let project = FilesystemProject::new(root.path()).unwrap();
        for (rejected, admitted) in [
            ("Cargo.toml", "member/Cargo.toml"),
            ("member/Cargo.toml", "Cargo.toml"),
        ] {
            let cap = PathCap {
                path: rejected,
                cap: 0,
            };
            let barriers = SelectedRustActivationBarriers::Admitted {
                unavailable: Default::default(),
                support: Some(&cap),
            };
            let (outcome, _, selected, _, state) =
                acquire_cargo_activation_rows_with_configuration_and_barriers(
                    &project,
                    &DependencyPackLimits::default(),
                    None,
                    None,
                    Some(&barriers),
                );
            assert!(state.cargo_barrier_triggered && !outcome.complete);
            assert!(
                selected
                    .iter()
                    .any(|(f, _)| f.rel_path() == Path::new(admitted))
            );
            assert!(
                !selected
                    .iter()
                    .any(|(f, _)| f.rel_path() == Path::new(rejected))
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#22308: capture rejection must preserve sibling budgets")]
    fn r2_capture_limit_applies_before_read_and_preserves_budget() {
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::analyzer::project_reads::ProjectReadSlot;
        use std::sync::Mutex;
        struct Counting {
            inner: FilesystemProject,
            project_reads: ProjectReadSlot,
            limits: Mutex<Vec<(std::path::PathBuf, usize)>>,
        }
        impl Project for Counting {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
                Some(&self.project_reads)
            }
            fn analyzer_languages(&self) -> BTreeSet<brokk_bifrost_core::analyzer::Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                l: brokk_bifrost_core::analyzer::Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(l)
            }
            fn file_by_rel_path(&self, p: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(p)
            }
            fn read_source_snapshot_limited(
                &self,
                f: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<ProjectSourceSnapshot>> {
                self.limits
                    .lock()
                    .unwrap()
                    .push((f.rel_path().to_path_buf(), max));
                self.inner.read_source_snapshot_limited(f, max)
            }
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("b")).unwrap();
        std::fs::write(root.path().join("Cargo.toml"), "x".repeat(256)).unwrap();
        let good = "[package]\nname='b'\nversion='0.1.0'\n";
        std::fs::write(root.path().join("b/Cargo.toml"), good).unwrap();
        let project = Counting {
            inner: FilesystemProject::new(root.path()).unwrap(),
            project_reads: Default::default(),
            limits: Default::default(),
        };
        let cap = PathCap {
            path: "Cargo.toml",
            cap: 4,
        };
        let barriers = SelectedRustActivationBarriers::Admitted {
            unavailable: Default::default(),
            support: Some(&cap),
        };
        let limits = DependencyPackLimits {
            max_source_files_per_artifact: 1,
            max_total_artifact_bytes: good.len() as u64,
            ..Default::default()
        };
        let (_, bytes, selected, _, state) =
            acquire_cargo_activation_rows_with_configuration_and_barriers(
                &project,
                &limits,
                None,
                None,
                Some(&barriers),
            );
        assert!(state.cargo_barrier_triggered);
        assert_eq!(bytes, good.len());
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].0.rel_path(), Path::new("b/Cargo.toml"));
        assert!(
            project
                .limits
                .lock()
                .unwrap()
                .iter()
                .any(|(path, cap)| path == Path::new("Cargo.toml") && *cap == 4)
        );
    }

    #[test]
    fn selected_cargo_activation_skips_selection_when_unavailable() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("healthy")).unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname='bad'\nversion='0.1.0'\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("healthy/Cargo.toml"),
            "[package]\nname='good'\nversion='0.1.0'\n",
        )
        .unwrap();
        let project = FilesystemProject::new(root.path()).unwrap();
        let mut barriers = SelectedRustActivationBarriers::default();
        barriers
            .unavailable_mut()
            .insert("Cargo.toml".into(), UnavailableConfigurationCause::Refused);
        barriers.unavailable_mut().insert(
            "missing/Cargo.lock".into(),
            UnavailableConfigurationCause::Oversized,
        );
        let (outcome, _, selected, _, _) =
            acquire_cargo_activation_rows_with_configuration_and_barriers(
                &project,
                &DependencyPackLimits::default(),
                None,
                None,
                Some(&barriers),
            );
        assert!(!outcome.complete);
        assert!(
            !selected
                .iter()
                .any(|(file, _)| file.rel_path() == Path::new("Cargo.toml"))
        );
        assert!(selected.is_empty());
        assert_eq!(
            outcome
                .diagnostics
                .iter()
                .filter(|d| d.code == "rust.cargo.unavailable")
                .count(),
            2
        );
        barriers = SelectedRustActivationBarriers::StoreUnavailable;
        let (outcome, _, selected, _, _) =
            acquire_cargo_activation_rows_with_configuration_and_barriers(
                &project,
                &DependencyPackLimits::default(),
                None,
                None,
                Some(&barriers),
            );
        assert!(selected.is_empty());
        assert!(!outcome.complete);
        assert!(
            outcome
                .diagnostics
                .iter()
                .any(|d| d.code == "rust.cargo.unavailable")
        );
    }

    #[test]
    fn selected_cargo_activation_cap_boundary() {
        let root = tempfile::tempdir().unwrap();
        let manifest = "[package]\nname='x'\nversion='0.1.0'\n";
        let lock = "version=4\n";
        std::fs::write(root.path().join("Cargo.toml"), manifest).unwrap();
        std::fs::write(root.path().join("Cargo.lock"), lock).unwrap();
        let project = FilesystemProject::new(root.path()).unwrap();
        struct Caps {
            manifest: std::sync::atomic::AtomicUsize,
            lock: std::sync::atomic::AtomicUsize,
        }
        impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for Caps {
            fn configuration_input_max_bytes(&self, path: &Path) -> Option<usize> {
                match path.file_name().and_then(|n| n.to_str()) {
                    Some("Cargo.toml") => {
                        Some(self.manifest.load(std::sync::atomic::Ordering::Relaxed))
                    }
                    Some("Cargo.lock") => {
                        Some(self.lock.load(std::sync::atomic::Ordering::Relaxed))
                    }
                    _ => None,
                }
            }
        }
        let caps = Caps {
            manifest: manifest.len().into(),
            lock: lock.len().into(),
        };
        let barriers = SelectedRustActivationBarriers::Admitted {
            unavailable: Default::default(),
            support: Some(&caps),
        };
        let run = |barriers: &SelectedRustActivationBarriers| {
            acquire_cargo_activation_rows_with_configuration_and_barriers(
                &project,
                &DependencyPackLimits::default(),
                None,
                None,
                Some(barriers),
            )
        };
        assert_eq!(run(&barriers).2.len(), 2);
        caps.manifest
            .store(manifest.len() - 1, std::sync::atomic::Ordering::Relaxed);
        caps.lock
            .store(lock.len() - 1, std::sync::atomic::Ordering::Relaxed);
        let (outcome, _, selected, _, _) = run(&barriers);
        assert!(selected.is_empty());
        assert!(!outcome.complete);
        assert_eq!(
            outcome
                .diagnostics
                .iter()
                .filter(|d| d.code == "rust.cargo.unavailable")
                .count(),
            2
        );
    }

    #[cfg(unix)]
    #[test]
    fn selected_cargo_activation_unrepresentable_lock_preserves_configuration() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("bad\\dir")).unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname='app'\nversion='0.1.0'\n",
        )
        .unwrap();
        std::fs::write(root.path().join("bad\\dir/Cargo.lock"), "version=4\n").unwrap();
        let project = FilesystemProject::new(root.path()).unwrap();
        let recorded = RustCargoConfiguration::default().with_acquisition_complete(true);
        let barriers = SelectedRustActivationBarriers::default();
        let (outcome, _, selected, configuration, state) =
            acquire_cargo_activation_rows_with_configuration_and_barriers(
                &project,
                &DependencyPackLimits::default(),
                None,
                Some(&recorded),
                Some(&barriers),
            );
        assert!(state.cargo_barrier_triggered);
        assert!(
            !selected
                .iter()
                .any(|(file, _)| file.rel_path() == Path::new("bad\\dir/Cargo.lock"))
        );
        assert!(!outcome.complete);
        assert!(configuration.acquisition_is_complete(Path::new("")));
    }
}
