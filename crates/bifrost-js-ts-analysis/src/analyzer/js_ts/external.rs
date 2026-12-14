#[cfg(test)]
use brokk_bifrost_analysis::analyzer::semantic_model::compiler;
use brokk_bifrost_analysis::analyzer::semantic_model::{identity, producer};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use semver::Version;
use serde_json::Value;
use tree_sitter::{Node, Parser};

use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::path_normalization::{NormalizePath, is_canonical_spelling};

use brokk_bifrost_semantic::analyzer::semantic::common::bounded_message;

use brokk_bifrost_analysis::analyzer::dependency_support::BoundedReadError;
use brokk_bifrost_analysis::analyzer::dependency_support::{
    PackageVersionActivation, workspace_version_activations,
};
use brokk_bifrost_analysis::analyzer::dependency_support::{
    declare_external_discovery_reads_complete, host_external_root, read_project_bounded_bytes,
    recorded_reads_diagnostic, refuse_external_discovery_reads, report_external_discovery_read,
    report_path_observation, resolve_host_external_path,
};
use brokk_bifrost_analysis::analyzer::semantic_model::{
    ExternalDiscoveryRead, PathObservationOp, canonicalize_observation,
};

use brokk_bifrost_analysis::analyzer::dependency_support::failed_dependency_pack_production as dependency_failure;

use brokk_bifrost_analysis::analyzer::dependency_support::read_bounded_bytes;

use brokk_bifrost_analysis::analyzer::dependency_support::select_dependency_input_snapshots;

use brokk_bifrost_analysis::analyzer::semantic_model::{
    BoundedDependencyDiagnostics, DependencyEvidence, DependencyEvidenceGapKind,
    DependencyEvidenceKind, DependencyFileEvidenceLimits,
};

use crate::analyzer::js_ts::dependency_evidence::js_ts_selected_dependency_file_evidence;

use brokk_bifrost_analysis::analyzer::dependency_support::resolve_dependency_path as resolve;
#[cfg(test)]
use producer::ExternalArtifactPackProducer;

use crate::analyzer::semantic_model::ActivationSelector;

use producer::ArtifactProducerLimits;

use producer::ArtifactProduction;

use producer::ArtifactProductionRequest;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredPayload;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredSemanticModelPack;

use brokk_bifrost_analysis::analyzer::semantic_model::AuthoredShard;

use producer::BoundedProducerDiagnostics;

use brokk_bifrost_analysis::analyzer::semantic_model::CatalogCoordinate;

use brokk_bifrost_analysis::analyzer::semantic_model::Compatibility;

use crate::analyzer::semantic_model::Completeness;

use crate::analyzer::semantic_model::DeclarationGuard;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyArtifactRole;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryProfile;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnostic;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticFields;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackProduction;

use brokk_bifrost_analysis::analyzer::semantic_model::DependencyProvenance;

use producer::ExactArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::ExactDependencyArtifact;

use producer::ExternalArtifactKind;

use crate::analyzer::semantic_model::HierarchyFact;

use crate::analyzer::semantic_model::HierarchyKind;

use crate::analyzer::semantic_model::Locator;

use crate::analyzer::semantic_model::MemberFact;

use identity::MemberIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::MemberKind;

use brokk_bifrost_analysis::analyzer::semantic_model::NameSelector;

use brokk_bifrost_analysis::analyzer::semantic_model::Parameter;

use crate::analyzer::semantic_model::Producer;

use producer::ProducerDiagnostic;

use producer::ProducerDiagnosticSeverity;

use brokk_bifrost_analysis::analyzer::semantic_model::Provenance;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependency;

use brokk_bifrost_analysis::analyzer::semantic_model::ResolvedDependencyArtifact;

use brokk_bifrost_analysis::analyzer::semantic_model::Safety;

use crate::analyzer::semantic_model::SemanticModelActivationEvidence;

use brokk_bifrost_analysis::analyzer::semantic_model::Signature;

use brokk_bifrost_analysis::analyzer::semantic_model::StandardLibraryPackExpectation;

use brokk_bifrost_analysis::analyzer::semantic_model::SuppressedDiagnostics;

use crate::analyzer::semantic_model::TypeFact;

use identity::TypeIdentity;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeKind;

use crate::analyzer::semantic_model::TypeRef;

use crate::analyzer::semantic_model::Visibility;

use brokk_bifrost_analysis::analyzer::semantic_model::carried_source_paths;

use producer::failed_artifact_production;

use identity::member_declaration_id;

use producer::read_exact_artifact_while;

use identity::type_declaration_id;

use brokk_bifrost_analysis::analyzer::semantic::topology::DependencyScope;

use brokk_bifrost_core::analyzer::tree_walk::named_children_iter;

use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;

use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed_as;

use brokk_bifrost_core::analyzer::config::JsTsDependencyDiscoveryConfig;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::project::Project;

use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_js_ts::model::node_text;
use brokk_bifrost_js_ts::syntax::static_string_literal_fragment;
use brokk_bifrost_js_ts::tsconfig::{
    TypeScriptLibrarySelection, canonical_library_name,
    effective_library_selection_for_project_config_with_reads,
    typescript_library_activation_closure,
};
use brokk_bifrost_js_ts::typescript::ts_is_global_internal_module as is_global_internal_module;

pub const TYPESCRIPT_STDLIB_PACKAGE: &str = "typescript";
pub const TYPESCRIPT_STDLIB_VERSION: &str = "7.0.2";
/// The TypeScript library declaration pack the pinned package selects
/// (authored in `BrokkAi/bifrost-packs`).
pub const TYPESCRIPT_STDLIB_PACK_ID: &str = "bifrost.typescript-stdlib";
const TYPESCRIPT_LIBRARY_ACTIVATION_DIAGNOSTIC: &str = "typescript.library.activation";

/// Built-in TypeScript activation evidence derived from one effective
/// `tsconfig` selection. Every row is exact about the pinned npm package and
/// carries one canonical `typescript-lib:<name>` configuration identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeScriptLibraryActivationOutcome {
    pub selection: TypeScriptLibrarySelection,
    pub evidence: Vec<SemanticModelActivationEvidence>,
    pub diagnostics: Vec<String>,
}

#[cfg(test)]
fn typescript_library_activation_evidence(
    config_path: &Path,
    canonical_root: &Path,
) -> TypeScriptLibraryActivationOutcome {
    let project =
        brokk_bifrost_core::analyzer::project::FilesystemProject::new(canonical_root).unwrap();
    let selection = effective_library_selection_for_project_config_with_reads(
        &project,
        config_path,
        &mut Default::default(),
    );
    typescript_activation_from_selection(selection)
}

fn typescript_activation_from_selection(
    selection: TypeScriptLibrarySelection,
) -> TypeScriptLibraryActivationOutcome {
    let evidence = if selection.is_complete() {
        typescript_library_activation_closure(selection.libraries())
            .iter()
            .map(|library| SemanticModelActivationEvidence {
                authored_block: None,
                language: "typescript".to_owned(),
                ecosystem: "npm".to_owned(),
                package: Some(CatalogCoordinate {
                    name: TYPESCRIPT_STDLIB_PACKAGE.to_owned(),
                    version: Some(
                        Version::parse(TYPESCRIPT_STDLIB_VERSION)
                            .expect("pinned TypeScript version is valid"),
                    ),
                }),
                module: None,
                toolchain: None,
                target: None,
                configuration: Some(format!("typescript-lib:{library}")),
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            })
            .collect()
    } else {
        Vec::new()
    };
    TypeScriptLibraryActivationOutcome {
        diagnostics: selection.diagnostics().to_vec(),
        selection,
        evidence,
    }
}

#[derive(Debug)]
struct NpmDiagnostic {
    code: &'static str,
    dependency_id: Option<String>,
    location: Option<String>,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DeclarationEntry {
    module: String,
    relative_path: PathBuf,
    route: String,
}

/// Resolve exact locally installed npm declaration entry points without adding dependency files
/// to the project's workspace source set.
pub fn resolve_js_ts_semantic_pack_dependencies(
    config: &JsTsDependencyDiscoveryConfig,
    project: &dyn Project,
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
) -> DependencyDiscoveryOutcome {
    if cancelled(cancellation) {
        return cancelled_outcome();
    }

    let root = project.root();
    // Workspace snapshots are tracked by Project, not by the external path
    // receipt format. Until discovery carries both authorities, do not reuse
    // an external-only receipt for a tree-backed result.
    if project.host_external_context().is_some() {
        refuse_external_discovery_reads();
    }
    let lockfiles = lockfile_candidates(config, root);
    let approved_roots = approved_package_roots(config, project);
    let mut dependencies = Vec::new();
    let mut diagnostics = Vec::new();
    let mut metadata_inputs_considered = 0usize;
    let mut installed_packages = Vec::new();
    let mut installed_locks = Vec::new();
    let host_available = host_external_root(project).is_some();
    if !host_available {
        refuse_external_discovery_reads();
        diagnostics.push(NpmDiagnostic {
            code: "npm.external.unavailable",
            dependency_id: None,
            location: None,
            message: "installed npm packages are unavailable without a host root".to_owned(),
        });
    }

    for lockfile in lockfiles {
        if cancelled(cancellation) {
            return cancelled_outcome();
        }
        let result = if project.host_external_context().is_some() {
            match lockfile.strip_prefix(root) {
                Ok(relative) => {
                    read_project_bounded_bytes(project, relative, config.max_lockfile_bytes)
                }
                Err(_) => {
                    refuse_external_discovery_reads();
                    Err("configured lockfile is outside the workspace".to_owned())
                }
            }
        } else if report_file_probe(&lockfile, config.max_lockfile_bytes) {
            read_json_bytes_bounded(&lockfile, config.max_lockfile_bytes).map(Some)
        } else {
            Ok(None)
        };
        let bytes = match result {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                if config
                    .lockfile_paths
                    .iter()
                    .any(|path| resolve(root, path) == lockfile)
                {
                    diagnostics.push(NpmDiagnostic {
                        code: "npm.lockfile.missing",
                        dependency_id: None,
                        location: Some(lockfile.display().to_string()),
                        message: "configured npm lockfile does not exist".to_owned(),
                    });
                }
                continue;
            }
            Err(message) => {
                diagnostics.push(NpmDiagnostic {
                    code: "npm.lockfile.invalid",
                    dependency_id: None,
                    location: Some(lockfile.display().to_string()),
                    message,
                });
                continue;
            }
        };
        let lock = match serde_json::from_slice(&bytes) {
            Ok(lock) => lock,
            Err(error) => {
                diagnostics.push(NpmDiagnostic {
                    code: "npm.lockfile.invalid",
                    dependency_id: None,
                    location: Some(lockfile.display().to_string()),
                    message: format!("could not parse JSON metadata: {error}"),
                });
                continue;
            }
        };
        installed_locks.push((lockfile.clone(), bytes));
        metadata_inputs_considered = metadata_inputs_considered.saturating_add(1);
        let packages = match exact_npm_packages_table(&lock) {
            Ok(packages) => packages,
            Err(message) => {
                diagnostics.push(NpmDiagnostic {
                    code: "npm.lockfile.unsupported",
                    dependency_id: None,
                    location: Some(lockfile.display().to_string()),
                    message,
                });
                continue;
            }
        };
        installed_packages.extend(
            packages
                .iter()
                .filter(|(path, _)| lock_path_contains_node_modules(path))
                .map(|(path, entry)| (lockfile.clone(), path.clone(), entry.clone())),
        );
    }
    installed_packages
        .sort_unstable_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));

    let mut observations: Vec<(String, String, Option<()>)> = Vec::new();

    for (lockfile, lock_path, lock_entry) in installed_packages {
        if !host_available {
            break;
        }
        if cancelled(cancellation) {
            return cancelled_outcome();
        }
        if dependencies.len() >= limits.max_dependencies {
            diagnostics.push(NpmDiagnostic {
                code: "limit.dependencies",
                dependency_id: None,
                location: Some(lockfile.display().to_string()),
                message: format!(
                    "npm dependency discovery exceeded the configured limit {}",
                    limits.max_dependencies
                ),
            });
            break;
        }
        metadata_inputs_considered = metadata_inputs_considered.saturating_add(1);
        match resolve_locked_package(
            project,
            &lockfile,
            &lock_path,
            &lock_entry,
            &approved_roots,
            config.max_package_manifest_bytes,
        ) {
            Ok(mut resolved) => dependencies.append(&mut resolved),
            Err(diagnostic) => diagnostics.push(diagnostic),
        }
    }

    let mut lock_diagnostics = BoundedDependencyDiagnostics::new(limits);
    let languages = project.analyzer_languages();
    let lock_languages = [Language::JavaScript, Language::TypeScript]
        .into_iter()
        .filter(|language| languages.contains(language))
        .collect::<Vec<_>>();
    if !lock_languages.is_empty() {
        let (mut locked, lock_cancelled, lock_observations) = npm_lock_activation_rows(
            project,
            &lock_languages,
            limits,
            cancellation,
            &mut lock_diagnostics,
            &installed_locks,
            config.max_lockfile_bytes,
        );
        if lock_cancelled {
            return cancelled_outcome();
        }
        metadata_inputs_considered = metadata_inputs_considered.saturating_add(locked.len());
        dependencies.append(&mut locked);
        observations.extend(
            lock_observations
                .into_iter()
                .map(|(package, version)| (package, version, None)),
        );
    }
    let ambiguous =
        brokk_bifrost_analysis::analyzer::dependency_support::ambiguous_package_versions(
            &observations,
        );
    brokk_bifrost_analysis::analyzer::dependency_support::block_ambiguous_packages(
        &mut dependencies,
        "npm",
        &ambiguous,
    );

    declare_external_discovery_reads_complete();
    dependencies.sort_by(|left, right| left.id.cmp(&right.id));
    dependencies.dedup_by(|left, right| left.id == right.id);
    let (lock_diagnostics, lock_suppressed) = lock_diagnostics.finish();
    // Every diagnostic below is mapped to error severity, so the truncated
    // tail is a count of dropped errors. Dropped dependencies are not
    // diagnostics and join the non-error bucket.
    let mut suppressed_diagnostics = SuppressedDiagnostics {
        warnings: lock_suppressed.warnings,
        errors: lock_suppressed.errors
            + (diagnostics.len() + lock_diagnostics.len()).saturating_sub(limits.max_diagnostics),
    };
    diagnostics.truncate(limits.max_diagnostics);
    if dependencies.len() > limits.max_dependencies {
        suppressed_diagnostics.warnings = dependencies.len() - limits.max_dependencies;
        dependencies.truncate(limits.max_dependencies);
    }
    let mut diagnostics: Vec<_> = diagnostics
        .into_iter()
        .map(|diagnostic| {
            DependencyPackDiagnostic::new(DependencyPackDiagnosticFields {
                severity: DependencyPackDiagnosticSeverity::Error,
                code: diagnostic.code.to_owned(),
                dependency_id: diagnostic.dependency_id,
                location: diagnostic.location,
                message: bounded_message(diagnostic.message, limits.max_diagnostic_message_bytes),
            })
        })
        .collect();
    let room = limits.max_diagnostics.saturating_sub(diagnostics.len());
    diagnostics.extend(lock_diagnostics.into_iter().take(room));
    let mut outcome = DependencyDiscoveryOutcome {
        incomplete_reason: None,
        profile: DependencyDiscoveryProfile {
            metadata_inputs_considered,
            dependencies_resolved: dependencies.len(),
            informational_evidence: Vec::new(),
        },
        dependencies,
        complete: diagnostics.is_empty() && suppressed_diagnostics.total() == 0,
        diagnostics,
        suppressed_diagnostics,
        cancelled: false,
    };
    if languages.contains(&Language::TypeScript) {
        let expectation = typescript_stdlib_expectation(&outcome);
        outcome.expect_standard_library_pack(expectation);
    }
    if languages.contains(&Language::JavaScript) {
        outcome.expect_standard_library_pack(StandardLibraryPackExpectation::not_selected(
            Language::JavaScript,
            TYPESCRIPT_STDLIB_PACK_ID,
            "no semantic pack declares the JavaScript standard library; this pack covers \
             TypeScript sources only"
                .to_owned(),
        ));
    }
    outcome
}

/// The public npm registry hosts whose tarballs name a published package
/// version. Other registries and git, file, link or workspace sources do not.
const NPM_PUBLIC_REGISTRIES: [&str; 2] = [
    "https://registry.npmjs.org/",
    "https://registry.yarnpkg.com/",
];

/// Whether a complete lock row's source names the public npm registry. pnpm
/// omits the tarball for registry packages and Yarn Berry spells registry
/// resolutions `<name>@npm:<version>`; every other spelling is a non-registry
/// source, which activates nothing.
fn npm_registry_source(row: &DependencyEvidence) -> bool {
    let condition = |kind: &str| {
        row.conditions
            .iter()
            .any(|condition| condition.kind == kind)
    };
    if condition("workspace_link") {
        return false;
    }
    match row.source.as_deref() {
        None => true,
        Some(source) => {
            NPM_PUBLIC_REGISTRIES
                .iter()
                .any(|registry| source.starts_with(registry))
                || row
                    .exact_version
                    .as_deref()
                    .is_some_and(|version| source == format!("{}@npm:{version}", row.package))
        }
    }
}

/// Lock observations as (package, raw version) pairs.
type NpmLockObservations = Vec<(String, String)>;

/// Every complete npm locked row, owned or not, as an ambiguity observation.
fn npm_ambiguity_observations(rows: &[DependencyEvidence]) -> NpmLockObservations {
    rows.iter()
        .filter(|row| {
            row.ecosystem == "npm" && row.kind == DependencyEvidenceKind::Locked && row.complete
        })
        .filter_map(|row| {
            // A non-exact source names another provider of the same package, just
            // like Ruby GIT/PATH rows, and must count toward ambiguity even though
            // it cannot itself activate a package model.
            let version = row
                .exact_version
                .as_deref()
                .or(row.source.as_deref())
                .filter(|v| !v.is_empty())?;
            Some((row.package.clone(), version.to_owned()))
        })
        .collect()
}

/// Package activation rows for the exact npm packages the workspace's
/// manifests lock (#11365).
///
/// A complete `locked` row that a workspace manifest owns (its importer edge
/// names the dependency under its own package name) and whose source is the
/// public npm registry becomes one artifact-less `npm` package row per
/// analyzed JS/TS language, naming the package and its exact version. Such a
/// row reads no `node_modules` and produces nothing: it selects only a
/// compatible installed or reviewed workspace pack. Fail-closed cases
/// activate nothing:
/// - raw lock-table rows no manifest owns, incomplete rows, workspace links,
///   git, file and other-registry sources, and non-semver versions;
/// - an `npm:` alias, whose import specifier is not the package name;
/// - a package the workspace locks at more than one version, counting aliased
///   instances, because activation is workspace-wide and one version's models
///   would apply to code that loads another. That ambiguity is reported as
///   `npm.lockfile.ambiguous_activation`.
///
/// Returns rows, cancellation, and the lock observations that decide
/// ambiguity: every complete locked row, owned or not, from the selected
/// inputs and from installed-only lockfiles.
fn npm_lock_activation_rows(
    project: &dyn Project,
    languages: &[Language],
    limits: &DependencyPackLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut BoundedDependencyDiagnostics,
    installed_locks: &[(PathBuf, Vec<u8>)],
    max_lockfile_bytes: u64,
) -> (Vec<ResolvedDependency>, bool, NpmLockObservations) {
    let (selected, _, selection_cancelled) = select_dependency_input_snapshots(
        project,
        "npm",
        "npm",
        super::is_js_ts_discovery_directory,
        |path| {
            brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolver::is_discovery_candidate(
                &super::dependency_packs::NpmDependencyResolver,
                path,
            )
        },
        limits,
        cancellation,
        diagnostics,
    );
    if selection_cancelled {
        return (Vec::new(), true, Vec::new());
    }
    let evidence = js_ts_selected_dependency_file_evidence(
        &selected,
        &DependencyFileEvidenceLimits::default(),
    );
    for gap in &evidence.gaps {
        // A row limit may have omitted lock rows; other gaps are interpretation
        // limits of rows that then activate nothing, and stay on the files-only
        // dependency-evidence surface.
        if gap.kind == DependencyEvidenceGapKind::Limit {
            diagnostics.push(DependencyPackDiagnostic::new(
                DependencyPackDiagnosticFields {
                    severity: DependencyPackDiagnosticSeverity::Error,
                    code: "limit.npm_lock_rows".to_owned(),
                    dependency_id: None,
                    location: Some(slash_path(&gap.build_file)),
                    message: gap.message.clone(),
                },
            ));
        }
    }
    let alias = |row: &DependencyEvidence| {
        row.conditions
            .iter()
            .find(|condition| condition.kind == "alias")
            .map(|condition| condition.value.clone())
    };
    // Unowned instances can still be loaded, so all complete locked rows count.
    // Use the same interpreter for indexed and installed-only lockfiles.
    let mut lock_observations = npm_ambiguity_observations(&evidence.rows);
    for (path, bytes) in installed_locks {
        let relative = path.strip_prefix(project.root()).unwrap_or(path);
        // Alias targets are determined by the lockfile's own declarations;
        // no manifest is needed for these non-activating observations.
        let max_bytes = usize::try_from(max_lockfile_bytes).unwrap_or(usize::MAX);
        let extra_limits = DependencyFileEvidenceLimits {
            max_file_bytes: max_bytes,
            max_total_bytes: max_bytes,
            ..DependencyFileEvidenceLimits::default()
        };
        let extra = match super::dependency_evidence::discover_npm_lock_file_evidence(
            super::dependency_evidence::JsTsEvidenceInput {
                path: relative,
                bytes,
            },
            &extra_limits,
            cancellation,
        ) {
            Ok(extra) => extra,
            Err(message) => {
                diagnostics.push(DependencyPackDiagnostic::new(
                    DependencyPackDiagnosticFields {
                        severity: DependencyPackDiagnosticSeverity::Error,
                        code: "npm.lockfile.projection".to_owned(),
                        dependency_id: None,
                        location: Some(slash_path(relative)),
                        message,
                    },
                ));
                continue;
            }
        };
        if cancelled(cancellation) {
            return (Vec::new(), true, Vec::new());
        }
        // Per-entry gaps remain on the evidence surface; incomplete rows are tracked in #18506.
        for gap in &extra.gaps {
            if gap.kind == DependencyEvidenceGapKind::Limit {
                diagnostics.push(DependencyPackDiagnostic::new(
                    DependencyPackDiagnosticFields {
                        severity: DependencyPackDiagnosticSeverity::Error,
                        code: "limit.npm_lock_rows".to_owned(),
                        dependency_id: None,
                        location: Some(slash_path(&gap.build_file)),
                        message: gap.message.clone(),
                    },
                ));
            }
        }
        lock_observations.extend(npm_ambiguity_observations(
            &extra
                .rows
                .iter()
                .filter(|row| row.build_file == relative)
                .cloned()
                .collect::<Vec<_>>(),
        ));
    }
    let owned = evidence.rows.iter().filter(|row| {
        row.ecosystem == "npm"
            && row.kind == DependencyEvidenceKind::Locked
            && row.complete
            && row.declared_by.is_some()
    });
    let observations = owned.filter_map(|row| {
        // A non-exact source names another provider of the same package, just
        // like Ruby GIT/PATH rows, and must count toward ambiguity even though
        // it cannot itself activate a package model.
        let version = row
            .exact_version
            .as_deref()
            .or(row.source.as_deref())
            .filter(|version| !version.is_empty())?;
        // Aliased and non-registry instances still block workspace activation.
        let activating = (row.exact_version.is_some()
            && alias(row).as_deref() == Some(row.package.as_str())
            && npm_registry_source(row))
        .then_some(row);
        Some((row.package.as_str(), version, activating))
    });
    let observations = observations.collect::<Vec<_>>();
    let mut rows = Vec::new();
    for (package, activation) in workspace_version_activations(observations) {
        let (version, owners) = match activation {
            PackageVersionActivation::Unique { version, rows } => (version, rows),
            PackageVersionActivation::Ambiguous(versions) => {
                let versions = versions.into_iter().collect::<BTreeSet<_>>();
                // Recorded reads: decided solely from selected workspace npm manifest
                // and lockfile project snapshots.
                diagnostics.push(recorded_reads_diagnostic(
                    "npm.lockfile.ambiguous_activation",
                    None,
                    format!(
                        "workspace manifests lock npm package {package} at versions {versions:?}; no version activates package-scoped semantic models"
                    ),
                ));
                continue;
            }
        };
        let Ok(parsed) = Version::parse(version) else {
            continue;
        };
        for row in owners {
            let owner = row
                .declared_by
                .as_deref()
                .expect("owned rows name their manifest");
            let mut provenance = vec![
                DependencyProvenance {
                    key: "npm.activation".to_owned(),
                    value: "exact_lock_row".to_owned(),
                },
                DependencyProvenance {
                    key: "npm.lockfile".to_owned(),
                    value: slash_path(&row.build_file),
                },
                DependencyProvenance {
                    key: "npm.lockfile_digest".to_owned(),
                    value: row.source_digest.clone(),
                },
                DependencyProvenance {
                    key: "package".to_owned(),
                    value: package.to_owned(),
                },
                DependencyProvenance {
                    key: "version".to_owned(),
                    value: version.to_owned(),
                },
            ];
            provenance.sort_by(|left, right| left.key.cmp(&right.key));
            for language in languages {
                let language = language.config_label();
                rows.push(ResolvedDependency {
                    id: format!("npm:lock:{language}:{owner}:{package}@{version}"),
                    evidence: SemanticModelActivationEvidence {
                        authored_block: None,
                        language: language.to_owned(),
                        ecosystem: "npm".to_owned(),
                        package: Some(CatalogCoordinate {
                            name: package.to_owned(),
                            version: Some(parsed.clone()),
                        }),
                        module: None,
                        toolchain: None,
                        target: None,
                        configuration: None,
                        production_input_digest: None,
                        verified_raw_artifacts: Vec::new(),
                    },
                    provenance: provenance.clone(),
                    artifacts: Vec::new(),
                    scope: row.scope,
                    declared_by: Some(owner.to_owned()),
                });
            }
        }
    }
    (rows, false, lock_observations)
}

/// What TypeScript discovery concluded about the TypeScript standard-library
/// pack (#3464).
///
/// The pack's shards select on the exact npm package
/// [`TYPESCRIPT_STDLIB_PACKAGE`]@[`TYPESCRIPT_STDLIB_VERSION`] together with
/// one `typescript-lib:<name>` configuration per library the effective
/// `tsconfig.json` selects. Locked-package discovery mints exactly those
/// artifact-less dependencies when the lockfile locks that version and
/// `node_modules` installs it, so their presence is the declaration.
fn typescript_stdlib_expectation(
    outcome: &DependencyDiscoveryOutcome,
) -> StandardLibraryPackExpectation {
    let is_typescript = |dependency: &&ResolvedDependency| {
        dependency
            .evidence
            .package
            .as_ref()
            .is_some_and(|package| package.name == TYPESCRIPT_STDLIB_PACKAGE)
    };
    let library_ids = outcome
        .dependencies
        .iter()
        .filter(is_typescript)
        .filter(|dependency| {
            dependency.artifacts.is_empty() && dependency.evidence.configuration.is_some()
        })
        .map(|dependency| dependency.id.clone())
        .collect::<Vec<_>>();
    if !library_ids.is_empty() {
        return StandardLibraryPackExpectation::declared(
            Language::TypeScript,
            TYPESCRIPT_STDLIB_PACK_ID,
            library_ids,
        );
    }
    let reason = if let Some(refusal) = outcome
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == TYPESCRIPT_LIBRARY_ACTIVATION_DIAGNOSTIC)
    {
        format!(
            "{}: {}",
            refusal.location.as_deref().unwrap_or("tsconfig.json"),
            refusal.message
        )
    } else if let Some(version) = outcome
        .dependencies
        .iter()
        .filter(is_typescript)
        .find_map(|dependency| dependency.evidence.package.as_ref()?.version.as_ref())
    {
        format!(
            "the workspace locks {TYPESCRIPT_STDLIB_PACKAGE} {version}; the pack selects only \
             {TYPESCRIPT_STDLIB_PACKAGE} {TYPESCRIPT_STDLIB_VERSION}"
        )
    } else {
        format!(
            "the workspace locks no {TYPESCRIPT_STDLIB_PACKAGE} \
             {TYPESCRIPT_STDLIB_VERSION} in package-lock.json and node_modules"
        )
    };
    StandardLibraryPackExpectation::not_selected(
        Language::TypeScript,
        TYPESCRIPT_STDLIB_PACK_ID,
        reason,
    )
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TypeScriptDeclarationPackProducer;

#[derive(Debug, Clone, Copy, Default)]
pub struct JsTsDependencyPackAdapter;

brokk_bifrost_semantic_model::implement_external_artifact_pack_producer!(
    TypeScriptDeclarationPackProducer,
    produce
);

impl TypeScriptDeclarationPackProducer {
    fn produce(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::TypeScriptDeclarationFile {
            return failed_artifact_production(
                "artifact.kind",
                "TypeScript declaration producer requires a declaration-file artifact",
                limits,
            );
        }
        let artifact =
            match read_exact_artifact_while(&request.path, limits, || cancelled(cancellation)) {
                Ok(artifact) => artifact,
                Err(diagnostic) => return ArtifactProduction::failed(diagnostic, limits),
            };
        self.produce_loaded_artifact(request, limits, cancellation, &artifact)
    }

    pub fn produce_loaded_artifact(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
    ) -> ArtifactProduction {
        if cancelled(cancellation) {
            return failed_loaded_production(
                "artifact.cancelled",
                "TypeScript declaration production was cancelled",
                artifact.sha256(),
                limits,
            );
        }
        let source = match std::str::from_utf8(artifact.bytes()) {
            Ok(source) => source,
            Err(_) => {
                return failed_loaded_production(
                    "typescript.declaration.encoding",
                    "TypeScript declaration artifact is not valid UTF-8",
                    artifact.sha256(),
                    limits,
                );
            }
        };
        let module_name = request
            .activation
            .iter()
            .find_map(|selector| selector.module.as_ref())
            .map(|module| module.name.clone())
            .unwrap_or_else(|| {
                request
                    .path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            });
        let locator_path = format!("{}.d.ts", module_name.replace(['/', '\\'], "_"));
        let outcome = parse_and_collect_declarations(
            source,
            &request.path.display().to_string(),
            locator_path,
            module_name,
            limits,
            cancellation,
            BoundedProducerDiagnostics::new(limits),
        );
        if outcome.cancelled {
            return failed_loaded_production(
                "artifact.cancelled",
                "TypeScript declaration production was cancelled",
                artifact.sha256(),
                limits,
            );
        }
        finish_typescript_production(
            request,
            artifact.sha256(),
            outcome.types,
            outcome.members,
            outcome.diagnostics,
        )
    }

    /// Produce one pack from an exact source set of npm declaration files.
    ///
    /// Each entry's importable module name is pinned explicitly by the spec
    /// (there is no on-disk `node_modules` layout to derive it from), and the
    /// package manifest is read only far enough to confirm the pinned tree
    /// actually names an npm package: a real `name` and an exact semantic
    /// `version`. An entry that fails to parse becomes a bounded reject
    /// diagnostic and makes the pack honestly partial, matching the Python
    /// stub source-set producer.
    pub fn produce_loaded_source_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        manifest_path: &str,
        declarations: &[(String, String)],
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::NpmPackageManifest {
            return failed_artifact_production(
                "artifact.kind",
                "npm package source-set producer requires an npm_package_manifest artifact",
                limits,
            );
        }
        let mut diagnostics = Vec::new();
        let mut suppressed_diagnostics = SuppressedDiagnostics::default();
        let partial = |diagnostics, suppressed_diagnostics| ArtifactProduction {
            loss_report: Default::default(),
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: None,
            completeness: Completeness::Partial,
            diagnostics,
            suppressed_diagnostics,
        };
        let Some(manifest_entry) = artifact
            .source_entries()
            .iter()
            .find(|entry| entry.relative_path() == manifest_path)
        else {
            diagnostics.push(ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Error,
                source_entry: None,
                code: "npm.package.manifest_missing".to_owned(),
                location: Some(manifest_path.to_owned()),
                declaration: None,
                message: "pinned npm source set does not contain its declared manifest".to_owned(),
            });
            return partial(diagnostics, suppressed_diagnostics);
        };
        if let Err(message) = validate_npm_manifest(manifest_entry.bytes()) {
            diagnostics.push(ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Error,
                source_entry: None,
                code: "npm.package.identity".to_owned(),
                location: Some(manifest_path.to_owned()),
                declaration: None,
                message,
            });
            return partial(diagnostics, suppressed_diagnostics);
        }

        let mut types = Vec::new();
        let mut members = Vec::new();
        for (module_name, declaration_path) in declarations {
            if cancelled(cancellation) {
                diagnostics.push(ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.cancelled".to_owned(),
                    location: None,
                    declaration: None,
                    message: "npm package source-set production was cancelled".to_owned(),
                });
                return partial(diagnostics, suppressed_diagnostics);
            }
            let Some(entry) = artifact
                .source_entries()
                .iter()
                .find(|entry| entry.relative_path() == declaration_path)
            else {
                diagnostics.push(ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Warning,
                    source_entry: None,
                    code: "npm.declarations.missing".to_owned(),
                    location: Some(declaration_path.clone()),
                    declaration: None,
                    message: "pinned npm source set does not contain its declared declaration file"
                        .to_owned(),
                });
                continue;
            };
            let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                diagnostics.push(ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Warning,
                    source_entry: None,
                    code: "typescript.declaration.encoding".to_owned(),
                    location: Some(declaration_path.clone()),
                    declaration: None,
                    message: "TypeScript declaration entry is not valid UTF-8".to_owned(),
                });
                continue;
            };
            let locator_path = format!("{}.d.ts", module_name.replace(['/', '\\'], "_"));
            let outcome = parse_and_collect_declarations(
                source,
                declaration_path,
                locator_path,
                module_name.clone(),
                limits,
                cancellation,
                BoundedProducerDiagnostics::new(limits),
            );
            if outcome.cancelled {
                diagnostics.push(ProducerDiagnostic {
                    severity: ProducerDiagnosticSeverity::Error,
                    source_entry: None,
                    code: "artifact.cancelled".to_owned(),
                    location: Some(declaration_path.clone()),
                    declaration: None,
                    message: "npm package source-set production was cancelled".to_owned(),
                });
                return partial(diagnostics, suppressed_diagnostics);
            }
            let (entry_diagnostics, entry_suppressed) = outcome.diagnostics.finish();
            diagnostics.extend(entry_diagnostics);
            suppressed_diagnostics += entry_suppressed;
            types.extend(outcome.types);
            members.extend(outcome.members);
        }
        types.sort_unstable_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
        members.sort_unstable_by(|left, right| {
            (&left.owner, &left.name, &left.id).cmp(&(&right.owner, &right.name, &right.id))
        });
        members.dedup_by(|left, right| left.id == right.id);
        let has_declarations =
            !members.is_empty() || types.iter().any(|fact| fact.type_kind != TypeKind::Module);
        if !has_declarations {
            diagnostics.push(ProducerDiagnostic {
                severity: ProducerDiagnosticSeverity::Error,
                source_entry: None,
                code: "npm.declarations.no_external_declarations".to_owned(),
                location: None,
                declaration: None,
                message: "pinned npm declaration files contain no exported or ambient declarations"
                    .to_owned(),
            });
        }
        let shard = AuthoredShard {
            id: "declarations.typescript.external".to_owned(),
            activation: request.activation.clone(),
            payload: AuthoredPayload::DeclarationFacts {
                assembly_identity: None,
                type_forwards: Vec::new(),
                types,
                members,
                relations: Vec::new(),
            },
            runtime_values: None,
            runtime_contracts: None,
            collection_flows: None,
            deferred_yields: None,
            conditional_type_refinements: None,
            callable_values: None,
            macro_effects: None,
        };
        let shards = if has_declarations {
            vec![shard]
        } else {
            Vec::new()
        };
        producer::finish_authored_pack_production(
            request,
            artifact.sha256(),
            "bifrost-typescript-declaration",
            "typescript",
            diagnostics,
            suppressed_diagnostics,
            shards,
        )
        .with_extraction(request.artifact_kind, artifact)
    }

    /// Produce one shard per canonical TypeScript built-in library from the
    /// exact `package.json` + `lib/*.d.ts` source set used by the pinned pack.
    ///
    /// Built-in declarations are ambient globals rather than npm modules. Each
    /// file is therefore collected in the global scope, and each shard carries
    /// a `typescript-lib:<canonical>` configuration selector so the workspace
    /// can activate precisely the effective `tsconfig` library set.
    pub fn produce_loaded_library_set(
        &self,
        request: &ArtifactProductionRequest,
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
        artifact: &ExactArtifact,
        manifest_path: &str,
        libraries: &[(String, String)],
    ) -> ArtifactProduction {
        if request.artifact_kind != ExternalArtifactKind::TypeScriptLibrarySet {
            return failed_loaded_production(
                "artifact.kind",
                "TypeScript library source-set producer requires a typescript_library_set artifact",
                artifact.sha256(),
                limits,
            );
        }
        let mut diagnostics = BoundedProducerDiagnostics::new(limits);
        let mut suppressed_diagnostics = SuppressedDiagnostics::default();
        let Some(manifest) = artifact
            .source_entries()
            .iter()
            .find(|entry| entry.relative_path() == manifest_path)
        else {
            diagnostics.error(
                "typescript.package.manifest_missing",
                Some(manifest_path.to_owned()),
                "pinned TypeScript source set does not contain package.json",
            );
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return ArtifactProduction {
                loss_report: Default::default(),
                artifact_sha256: Some(artifact.sha256().to_owned()),
                pack: None,
                completeness: Completeness::Partial,
                diagnostics,
                suppressed_diagnostics,
            };
        };
        if let Err(message) = validate_typescript_manifest(manifest.bytes()) {
            diagnostics.error(
                "typescript.package.identity",
                Some(manifest_path.to_owned()),
                message,
            );
            let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
            return ArtifactProduction {
                loss_report: Default::default(),
                artifact_sha256: Some(artifact.sha256().to_owned()),
                pack: None,
                completeness: Completeness::Partial,
                diagnostics,
                suppressed_diagnostics,
            };
        }

        let mut names = libraries
            .iter()
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            diagnostics.error(
                "typescript.library.duplicate",
                None,
                "pinned TypeScript source set contains a duplicate canonical library",
            );
        }
        let mut references_by_library = BTreeMap::<String, Vec<String>>::new();
        for (library_name, declaration_path) in libraries {
            let Some(entry) = artifact
                .source_entries()
                .iter()
                .find(|entry| entry.relative_path() == declaration_path)
            else {
                continue;
            };
            let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                continue;
            };
            let mut tree_parser = Parser::new();
            tree_parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
                .expect("tree-sitter TypeScript language must load");
            let Some(tree) = tree_parser.parse(source, None) else {
                continue;
            };
            if tree.root_node().has_error() {
                continue;
            }
            let mut references = Vec::new();
            for reference in triple_slash_library_references(tree.root_node(), source) {
                if let TripleSlashLibraryReference::Known(name) = reference {
                    references.push(name);
                }
            }
            references.sort_unstable();
            references.dedup();
            references_by_library.insert(library_name.clone(), references);
        }
        let mut shards = Vec::new();
        let mut seen_paths = BTreeSet::new();
        let mut remaining_records = limits.max_records;
        for (library_name, declaration_path) in libraries {
            let path_name = Path::new(declaration_path)
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix("lib."))
                .and_then(canonical_library_name);
            if canonical_library_name(library_name) != Some(library_name.clone())
                || path_name.as_deref() != Some(library_name.as_str())
            {
                diagnostics.error(
                    "typescript.library.identity",
                    Some(declaration_path.clone()),
                    format!(
                        "library {library_name} is not a canonical TypeScript 7.0.2 declaration identity"
                    ),
                );
                continue;
            }
            if !seen_paths.insert(declaration_path.clone()) {
                diagnostics.error(
                    "typescript.library.duplicate_path",
                    Some(declaration_path.clone()),
                    "pinned TypeScript source set contains a duplicate declaration path",
                );
                continue;
            }
            if cancelled(cancellation) {
                diagnostics.error(
                    "artifact.cancelled",
                    Some(declaration_path.clone()),
                    "TypeScript library source-set production was cancelled",
                );
                break;
            }
            let Some(entry) = artifact
                .source_entries()
                .iter()
                .find(|entry| entry.relative_path() == declaration_path)
            else {
                diagnostics.error(
                    "typescript.library.missing",
                    Some(declaration_path.clone()),
                    "pinned TypeScript library declaration is missing",
                );
                continue;
            };
            let Ok(source) = std::str::from_utf8(entry.bytes()) else {
                diagnostics.error(
                    "typescript.declaration.encoding",
                    Some(declaration_path.clone()),
                    "TypeScript library declaration is not valid UTF-8",
                );
                continue;
            };
            let mut tree_parser = Parser::new();
            tree_parser
                .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
                .expect("tree-sitter TypeScript language must load");
            let Some(tree) = tree_parser.parse(source, None) else {
                diagnostics.error(
                    "typescript.declaration.parse",
                    Some(declaration_path.clone()),
                    "TypeScript library declaration could not be parsed",
                );
                continue;
            };
            if tree.root_node().has_error() && has_unrecoverable_typescript_errors(tree.root_node())
            {
                diagnostics.error(
                    "typescript.declaration.parse",
                    Some(declaration_path.clone()),
                    "TypeScript library declaration contains malformed or unsupported syntax",
                );
                continue;
            }
            let references = triple_slash_library_references(tree.root_node(), source);
            for reference in references {
                match reference {
                    TripleSlashLibraryReference::Known(reference) => {
                        if !libraries.iter().any(|(name, _)| name == &reference) {
                            diagnostics.error(
                                "typescript.library.reference_missing",
                                Some(declaration_path.clone()),
                                format!(
                                    "library {library_name} references unpinned built-in library {reference}"
                                ),
                            );
                        }
                    }
                    TripleSlashLibraryReference::Unknown(reference) => diagnostics.error(
                        "typescript.library.reference_unknown",
                        Some(declaration_path.clone()),
                        format!(
                            "library {library_name} references unknown built-in library {reference}"
                        ),
                    ),
                    TripleSlashLibraryReference::Malformed(message) => diagnostics.error(
                        "typescript.library.reference_malformed",
                        Some(declaration_path.clone()),
                        format!(
                            "library {library_name} has malformed triple-slash reference: {message}"
                        ),
                    ),
                }
            }
            if remaining_records == 0 {
                diagnostics.warning(
                    "limit.records",
                    Some(declaration_path.clone()),
                    format!(
                        "TypeScript library source set exhausted the {} record budget",
                        limits.max_records
                    ),
                );
                break;
            }
            let mut library_limits = *limits;
            library_limits.max_records = remaining_records;
            let mut collector = DeclarationCollector::new(
                source,
                declaration_path.clone(),
                format!("global.{library_name}"),
                &library_limits,
                cancellation,
                BoundedProducerDiagnostics::new(limits),
            );
            collector.collect_global(tree.root_node());
            let DeclarationCollector {
                mut types,
                mut members,
                diagnostics: collector_diagnostics,
                cancelled: collector_cancelled,
                remaining_records: collector_remaining_records,
                ..
            } = collector;
            remaining_records = collector_remaining_records;
            let (collector_diagnostics, collector_suppressed) = collector_diagnostics.finish();
            suppressed_diagnostics += collector_suppressed;
            for diagnostic in collector_diagnostics {
                match diagnostic.severity {
                    ProducerDiagnosticSeverity::Warning => diagnostics.warning(
                        diagnostic.code,
                        diagnostic.location,
                        diagnostic.message,
                    ),
                    ProducerDiagnosticSeverity::Error => {
                        diagnostics.error(diagnostic.code, diagnostic.location, diagnostic.message)
                    }
                }
            }
            if collector_cancelled {
                diagnostics.error(
                    "artifact.cancelled",
                    Some(declaration_path.clone()),
                    "TypeScript library source-set production was cancelled",
                );
                break;
            }
            types.sort_unstable_by(|left, right| {
                (&left.name, &left.id).cmp(&(&right.name, &right.id))
            });
            members.sort_unstable_by(|left, right| {
                (&left.owner, &left.name, &left.id).cmp(&(&right.owner, &right.name, &right.id))
            });
            members.dedup_by(|left, right| left.id == right.id);
            let mut activation = request.activation.clone();
            if activation.is_empty() {
                activation.push(ActivationSelector {
                    production_input_digest: None,
                    package: None,
                    module: None,
                    toolchain: None,
                    targets: Vec::new(),
                    configurations: Vec::new(),
                    artifact_sha256: None,
                });
            }
            for selector in &mut activation {
                selector.package = Some(NameSelector {
                    name: TYPESCRIPT_STDLIB_PACKAGE.to_owned(),
                    version: Some(format!("={TYPESCRIPT_STDLIB_VERSION}")),
                });
                selector.configurations = library_activation_configurations(
                    library_name,
                    libraries,
                    &references_by_library,
                );
                // Runtime discovery intentionally emits no local artifact. The
                // installed pinned pack must therefore match package/version
                // and `typescript-lib:<name>` evidence alone.
                selector.artifact_sha256 = None;
            }
            shards.push(AuthoredShard {
                id: format!("declarations.typescript.lib.{library_name}"),
                activation,
                payload: AuthoredPayload::DeclarationFacts {
                    assembly_identity: None,
                    type_forwards: Vec::new(),
                    types,
                    members,
                    relations: Vec::new(),
                },
                runtime_values: None,
                runtime_contracts: None,
                collection_flows: None,
                deferred_yields: None,
                conditional_type_refinements: None,
                callable_values: None,
                macro_effects: None,
            });
        }
        shards.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        consolidate_library_shards(&mut shards, &mut diagnostics);
        if shards.is_empty() {
            diagnostics.error(
                "typescript.library.no_declarations",
                None,
                "pinned TypeScript library source set produced no declaration shards",
            );
        }
        let (diagnostics, own_suppressed_diagnostics) = diagnostics.finish();
        suppressed_diagnostics += own_suppressed_diagnostics;
        let completeness = if diagnostics.is_empty() && suppressed_diagnostics.total() == 0 {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
        ArtifactProduction {
            loss_report: Default::default(),
            artifact_sha256: Some(artifact.sha256().to_owned()),
            pack: (!shards.is_empty()).then(|| AuthoredSemanticModelPack {
                extraction: Some(<brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtraction as brokk_bifrost_semantic_model::analyzer::semantic_model::ArtifactExtractionExt>::from_artifact(request.artifact_kind, artifact)),
schema_version: crate::analyzer::semantic_model::SEMANTIC_MODEL_SCHEMA_VERSION,
                pack_id: request.pack_id.clone(),
                version: request.pack_version.clone(),
                producer: Producer {
                    name: "bifrost-typescript-declaration".to_owned(),
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
                language: "typescript".to_owned(),
                ecosystem: request.ecosystem.clone(),
                compatibility: request.compatibility.clone(),
                provenance: request.provenance.clone(),
                license: request.license.clone(),
                completeness,
                safety: request.safety.clone(),
                carried_sources: carried_source_paths(&shards),
                cpp_portability: None,
                python_correspondence: None,
                rust_external_reexports: Vec::new(),
        rust_external_reexports_truncated: false,
        rust_external_reexports_glob_incomplete: false,
                shards,
            }),
            completeness,
            diagnostics,
            suppressed_diagnostics,
        }
    }
}

fn consolidate_library_shards(
    shards: &mut [AuthoredShard],
    diagnostics: &mut BoundedProducerDiagnostics,
) {
    let mut canonical = BTreeMap::<String, (usize, TypeFact)>::new();
    let mut configurations = BTreeMap::<String, BTreeSet<String>>::new();
    for (shard_index, shard) in shards.iter().enumerate() {
        let AuthoredPayload::DeclarationFacts { types, .. } = &shard.payload else {
            continue;
        };
        let shard_configurations = shard
            .activation
            .iter()
            .flat_map(|selector| selector.configurations.iter().cloned())
            .collect::<BTreeSet<_>>();
        for incoming in types {
            configurations
                .entry(incoming.name.clone())
                .or_default()
                .extend(shard_configurations.iter().cloned());
            let Some((owner, existing)) = canonical.get_mut(&incoming.name) else {
                canonical.insert(incoming.name.clone(), (shard_index, incoming.clone()));
                continue;
            };
            if existing.type_kind != incoming.type_kind {
                diagnostics.error(
                    "typescript.declaration.incompatible_merge",
                    None,
                    format!(
                        "library shards disagree on the TypeScript declaration kind of {}",
                        incoming.name
                    ),
                );
                continue;
            }
            for relation in &incoming.hierarchy {
                if !existing.hierarchy.contains(relation) {
                    existing.hierarchy.push(relation.clone());
                }
            }
            for alias in &incoming.aliases {
                if !existing.aliases.contains(alias) {
                    existing.aliases.push(alias.clone());
                }
            }
            for surface in &incoming.extension_surfaces {
                if !existing.extension_surfaces.contains(surface) {
                    existing.extension_surfaces.push(surface.clone());
                }
            }
            existing.guard = DeclarationGuard::union(existing.guard.take(), incoming.guard.clone());
            if existing.type_parameters.is_empty() {
                existing.type_parameters = incoming.type_parameters.clone();
            }
            if existing.underlying_type.is_none() {
                existing.underlying_type = incoming.underlying_type.clone();
            }
            *owner = (*owner).min(shard_index);
        }
    }

    let mut seen_members = BTreeSet::new();
    for (shard_index, shard) in shards.iter_mut().enumerate() {
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &mut shard.payload else {
            continue;
        };
        types.retain(|type_fact| {
            canonical
                .get(&type_fact.name)
                .is_some_and(|(owner, _)| *owner == shard_index)
        });
        for type_fact in types.iter_mut() {
            if let Some((_, merged)) = canonical.get(&type_fact.name) {
                *type_fact = merged.clone();
            }
        }
        let shard_configurations = types
            .iter()
            .flat_map(|type_fact| configurations.get(&type_fact.name).into_iter().flatten())
            .cloned()
            .collect::<Vec<_>>();
        if !shard_configurations.is_empty() {
            for selector in &mut shard.activation {
                selector.configurations = shard_configurations.clone();
            }
        }
        members.retain(|member| seen_members.insert(member.id.clone()));
    }
}

/// The result of parsing and collecting declarations from one TypeScript
/// declaration source. `types`/`members` are empty on a parse failure, on a
/// tree with syntax errors, and on cancellation; `diagnostics` names which.
struct DeclarationCollectionOutcome {
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    diagnostics: BoundedProducerDiagnostics,
    cancelled: bool,
}

#[allow(clippy::too_many_arguments)]
fn parse_and_collect_declarations(
    source: &str,
    diagnostic_path: &str,
    locator_path: String,
    module_name: String,
    limits: &ArtifactProducerLimits,
    cancellation: Option<&CancellationToken>,
    mut diagnostics: BoundedProducerDiagnostics,
) -> DeclarationCollectionOutcome {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
        .expect("tree-sitter TypeScript language must load");
    let Some(tree) = parser.parse(source, None) else {
        diagnostics.error(
            "typescript.declaration.parse",
            Some(diagnostic_path.to_owned()),
            "TypeScript declaration artifact could not be parsed",
        );
        return DeclarationCollectionOutcome {
            types: Vec::new(),
            members: Vec::new(),
            diagnostics,
            cancelled: false,
        };
    };
    if tree.root_node().has_error() && has_unrecoverable_typescript_errors(tree.root_node()) {
        diagnostics.error(
            "typescript.declaration.parse",
            Some(diagnostic_path.to_owned()),
            "TypeScript declaration artifact contains malformed or unsupported syntax",
        );
        return DeclarationCollectionOutcome {
            types: Vec::new(),
            members: Vec::new(),
            diagnostics,
            cancelled: false,
        };
    }
    let mut collector = DeclarationCollector::new(
        source,
        locator_path,
        module_name,
        limits,
        cancellation,
        diagnostics,
    );
    collector.collect(tree.root_node());
    let DeclarationCollector {
        mut types,
        mut members,
        diagnostics,
        cancelled,
        ..
    } = collector;
    if cancelled {
        return DeclarationCollectionOutcome {
            types: Vec::new(),
            members: Vec::new(),
            diagnostics,
            cancelled: true,
        };
    }
    types.sort_unstable_by(|left, right| (&left.name, &left.id).cmp(&(&right.name, &right.id)));
    members.sort_unstable_by(|left, right| {
        (&left.owner, &left.name, &left.id).cmp(&(&right.owner, &right.name, &right.id))
    });
    members.dedup_by(|left, right| left.id == right.id);
    DeclarationCollectionOutcome {
        types,
        members,
        diagnostics,
        cancelled: false,
    }
}

/// Validate that pinned npm manifest bytes name a real package: valid JSON
/// with a non-empty `name` and an exact semantic `version`.
fn validate_npm_manifest(bytes: &[u8]) -> Result<(), String> {
    let manifest: Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("manifest is not valid JSON: {error}"))?;
    let name = manifest
        .get("name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    if name.is_none() {
        return Err("manifest package name is missing".to_owned());
    }
    let version_text = manifest
        .get("version")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "manifest package version is missing".to_owned())?;
    Version::parse(version_text).map_err(|_| {
        format!("manifest version is not an exact semantic version: {version_text}")
    })?;
    Ok(())
}

fn validate_typescript_manifest(bytes: &[u8]) -> Result<(), String> {
    let manifest: Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("manifest is not valid JSON: {error}"))?;
    let name = manifest.get("name").and_then(Value::as_str);
    if name != Some(TYPESCRIPT_STDLIB_PACKAGE) {
        return Err("pinned library manifest must name the typescript package".to_owned());
    }
    let version = manifest.get("version").and_then(Value::as_str);
    if version != Some(TYPESCRIPT_STDLIB_VERSION) {
        return Err("pinned library manifest must be TypeScript version 7.0.2".to_owned());
    }
    if manifest.get("license").and_then(Value::as_str) != Some("Apache-2.0") {
        return Err("pinned library manifest must carry the Apache-2.0 license".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TripleSlashLibraryReference {
    Known(String),
    Unknown(String),
    Malformed(String),
}

/// Read triple-slash `lib` references from parsed comment nodes. The small
/// directive parser accepts the whitespace forms TypeScript permits, while
/// keeping ordinary comments and non-`lib` directives out of the result.
fn triple_slash_library_references(
    root: Node<'_>,
    source: &str,
) -> Vec<TripleSlashLibraryReference> {
    let mut references = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "comment" {
            let text = node_text(node, source).trim();
            if let Some(directive) = text.strip_prefix("///")
                && let Some(reference) = parse_triple_slash_library_directive(directive)
            {
                references.push(reference);
            }
        }
        push_named_children_reversed(node, &mut stack);
    }
    references
}

fn parse_triple_slash_library_directive(text: &str) -> Option<TripleSlashLibraryReference> {
    let start = text.find("<reference")? + "<reference".len();
    let Some(end) = text[start..].find('>').map(|offset| offset + start) else {
        return Some(TripleSlashLibraryReference::Malformed(
            "reference directive has no closing `>`".to_owned(),
        ));
    };
    let mut content = text[start..end].trim();
    if content.ends_with('/') {
        content = content[..content.len() - 1].trim_end();
    }
    let lib_start = content.find("lib")?;
    let after_name = &content[lib_start + 3..];
    if after_name
        .chars()
        .next()
        .is_some_and(|character| !character.is_ascii_whitespace() && character != '=')
    {
        return Some(TripleSlashLibraryReference::Malformed(
            "malformed lib attribute name".to_owned(),
        ));
    }
    let Some(equals) = after_name.find('=') else {
        return Some(TripleSlashLibraryReference::Malformed(
            "lib attribute has no `=`".to_owned(),
        ));
    };
    let mut value = after_name[equals + 1..].trim_start();
    let Some(quote) = value.as_bytes().first().copied() else {
        return Some(TripleSlashLibraryReference::Malformed(
            "lib attribute has no value".to_owned(),
        ));
    };
    if quote != b'"' && quote != b'\'' {
        return Some(TripleSlashLibraryReference::Malformed(
            "lib attribute must use a quoted value".to_owned(),
        ));
    }
    value = &value[1..];
    let Some(end_quote) = value.find(quote as char) else {
        return Some(TripleSlashLibraryReference::Malformed(
            "lib attribute has no closing quote".to_owned(),
        ));
    };
    let raw = value[..end_quote].trim();
    if raw.is_empty() {
        return Some(TripleSlashLibraryReference::Malformed(
            "lib attribute is empty".to_owned(),
        ));
    }
    match canonical_library_name(raw) {
        Some(name) => Some(TripleSlashLibraryReference::Known(name)),
        None => Some(TripleSlashLibraryReference::Unknown(raw.to_owned())),
    }
}

fn library_activation_configurations(
    library_name: &str,
    libraries: &[(String, String)],
    references_by_library: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut configurations = BTreeSet::new();
    for (candidate, _) in libraries {
        let mut stack = vec![candidate.as_str()];
        let mut visited = BTreeSet::new();
        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue;
            }
            if current == library_name {
                configurations.insert(format!("typescript-lib:{candidate}"));
                break;
            }
            if let Some(references) = references_by_library.get(current) {
                stack.extend(references.iter().map(String::as_str));
            }
        }
    }
    if configurations.is_empty() {
        configurations.insert(format!("typescript-lib:{library_name}"));
    }
    configurations.into_iter().collect()
}

impl DependencyPackAdapter for JsTsDependencyPackAdapter {
    fn adapter_name(&self) -> &str {
        "bifrost-js-ts-dependency"
    }

    fn producer(&self) -> Producer {
        (Producer::for_name("bifrost-typescript-declaration")).with_dependency_revision()
    }

    /// An npm lock row names a package coordinate and no artifact, so it
    /// selects only compatible installed or reviewed workspace packs (#11365).
    /// The TypeScript standard-library rows also carry no artifact, but they
    /// name a library configuration and select the declared stdlib pack.
    fn installed_packs_only(&self, dependency: &ResolvedDependency) -> bool {
        dependency.artifacts.is_empty()
            && dependency.evidence.package.is_some()
            && dependency.evidence.configuration.is_none()
    }

    fn can_produce(&self, dependency: &ResolvedDependency) -> bool {
        if dependency.evidence.language == "typescript"
            && dependency.evidence.ecosystem == "npm"
            && dependency.evidence.package.as_ref().is_some_and(|package| {
                package.name == TYPESCRIPT_STDLIB_PACKAGE
                    && package.version.as_ref().is_some_and(|version| {
                        version == &Version::parse(TYPESCRIPT_STDLIB_VERSION).expect("valid pin")
                    })
            })
            && dependency.artifacts.len() == 1
            && dependency.artifacts[0].kind == ExternalArtifactKind::TypeScriptLibrarySet
        {
            return true;
        }
        dependency.evidence.language == "typescript"
            && dependency.evidence.ecosystem == "npm"
            && dependency.artifacts.len() == 2
            && dependency.artifacts.iter().any(|artifact| {
                artifact.role == DependencyArtifactRole::Metadata
                    && artifact.kind == ExternalArtifactKind::NpmPackageManifest
            })
            && dependency.artifacts.iter().any(|artifact| {
                artifact.role == DependencyArtifactRole::Declarations
                    && artifact.kind == ExternalArtifactKind::TypeScriptDeclarationFile
            })
    }

    fn produce(
        &self,
        dependency: &ResolvedDependency,
        artifacts: &[ExactDependencyArtifact],
        limits: &ArtifactProducerLimits,
        cancellation: Option<&CancellationToken>,
    ) -> DependencyPackProduction {
        if dependency
            .artifacts
            .iter()
            .any(|artifact| artifact.kind == ExternalArtifactKind::TypeScriptLibrarySet)
        {
            if artifacts.len() != 1
                || artifacts[0].kind() != ExternalArtifactKind::TypeScriptLibrarySet
            {
                return dependency_failure(
                    "artifact.count",
                    "TypeScript library production requires exactly one pinned source set",
                );
            }
            let source_set = &artifacts[0];
            let mut libraries = source_set
                .source_entries()
                .iter()
                .filter(|entry| entry.relative_path() != "package.json")
                .filter_map(|entry| {
                    let file_name = Path::new(entry.relative_path())
                        .file_name()
                        .and_then(|name| name.to_str())
                        .and_then(|name| name.strip_prefix("lib."))?;
                    let name = canonical_library_name(file_name)?;
                    // TypeScript ships compatibility aliases such as
                    // lib.es6.d.ts alongside the canonical lib.es2015.d.ts.
                    // Keep one pinned identity and reject aggregate aliases
                    // that would otherwise create duplicate shards.
                    (file_name == format!("{name}.d.ts"))
                        .then(|| (name, entry.relative_path().to_owned()))
                })
                .collect::<Vec<_>>();
            libraries.sort_unstable();
            if libraries.is_empty() {
                return dependency_failure(
                    "typescript.library.empty",
                    "TypeScript library source set contains no lib/*.d.ts declarations",
                );
            }
            let mut request = typescript_library_production_request(dependency);
            request.path = source_set.path().to_owned();
            let production = TypeScriptDeclarationPackProducer.produce_loaded_library_set(
                &request,
                limits,
                cancellation,
                source_set.exact(),
                "package.json",
                &libraries,
            );
            return DependencyPackProduction {
                loss_report: Default::default(),
                pack: production.pack,
                diagnostics: production.diagnostics,
                suppressed_diagnostics: production.suppressed_diagnostics,
            };
        }
        let Some(declaration) = artifacts.iter().find(|artifact| {
            artifact.role() == DependencyArtifactRole::Declarations
                && artifact.kind() == ExternalArtifactKind::TypeScriptDeclarationFile
        }) else {
            return dependency_failure(
                "artifact.role",
                "npm dependency production requires one declaration artifact",
            );
        };
        let valid_manifest_count = artifacts
            .iter()
            .filter(|artifact| {
                artifact.role() == DependencyArtifactRole::Metadata
                    && artifact.kind() == ExternalArtifactKind::NpmPackageManifest
            })
            .count();
        if artifacts.len() != 2 || valid_manifest_count != 1 {
            return dependency_failure(
                "artifact.count",
                "npm dependency production requires exactly one package manifest and one declaration artifact",
            );
        }
        let mut request = js_ts_dependency_production_request(dependency);
        request.path = declaration.path().to_owned();
        let mut production = TypeScriptDeclarationPackProducer.produce_loaded_artifact(
            &request,
            limits,
            cancellation,
            declaration.exact(),
        );
        debug_assert_eq!(
            production.artifact_sha256.as_deref(),
            Some(declaration.sha256())
        );
        if let Some(pack) = production.pack.as_mut() {
            pack.producer = self.producer();
        }
        DependencyPackProduction {
            loss_report: Default::default(),
            pack: production.pack,
            diagnostics: production.diagnostics,
            suppressed_diagnostics: production.suppressed_diagnostics,
        }
    }
}

struct DeclarationCollector<'source, 'cancel> {
    source: &'source str,
    artifact_path: String,
    root_module_name: String,
    limits: &'source ArtifactProducerLimits,
    cancellation: Option<&'cancel CancellationToken>,
    diagnostics: BoundedProducerDiagnostics,
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    type_index_by_name: HashMap<String, usize>,
    export_aliases: HashMap<String, Vec<String>>,
    external_module: bool,
    remaining_records: usize,
    cancelled: bool,
    record_limit_hit: bool,
    global_scope: bool,
}

#[derive(Clone)]
struct PendingDeclaration<'tree> {
    node: Node<'tree>,
    owner_name: String,
    owner_id: String,
    exported: bool,
    ambient: bool,
}

struct MemberDraft {
    name: String,
    member_kind: MemberKind,
    visibility: Visibility,
    is_static: bool,
    signature: Option<Signature>,
}

impl<'source, 'cancel> DeclarationCollector<'source, 'cancel> {
    fn new(
        source: &'source str,
        artifact_path: String,
        root_module_name: String,
        limits: &'source ArtifactProducerLimits,
        cancellation: Option<&'cancel CancellationToken>,
        diagnostics: BoundedProducerDiagnostics,
    ) -> Self {
        Self {
            source,
            artifact_path,
            root_module_name,
            limits,
            cancellation,
            diagnostics,
            types: Vec::new(),
            members: Vec::new(),
            type_index_by_name: HashMap::default(),
            export_aliases: HashMap::default(),
            external_module: false,
            remaining_records: limits.max_records,
            cancelled: false,
            record_limit_hit: false,
            global_scope: false,
        }
    }

    fn collect(&mut self, root: Node<'_>) {
        self.export_aliases = explicit_export_aliases(root, self.source);
        self.external_module = (0..root.named_child_count()).any(|index| {
            root.named_child(index).is_some_and(|child| {
                matches!(child.kind(), "import_statement" | "export_statement")
            })
        });
        let root_name = self.root_module_name.clone();
        let Some(root_id) =
            self.add_type(&root_name, TypeKind::Module, root, Vec::new(), Vec::new())
        else {
            return;
        };
        let mut stack = Vec::new();
        push_named_children_reversed_as(root, &mut stack, |child| PendingDeclaration {
            node: child,
            owner_name: root_name.clone(),
            owner_id: root_id.clone(),
            exported: !self.external_module,
            ambient: false,
        });
        while let Some(pending) = stack.pop() {
            if cancelled(self.cancellation) {
                self.cancelled = true;
                return;
            }
            self.visit(pending, &mut stack);
        }
        self.resolve_local_hierarchy_ids();
        self.apply_export_aliases(&root_id);
        if self.record_limit_hit {
            self.diagnostics.warning(
                "limit.records",
                None,
                format!(
                    "producer stopped after {} declaration records",
                    self.limits.max_records
                ),
            );
        }
    }

    /// Collect a `lib.*.d.ts` file in the ambient global scope.  Built-in
    /// libraries declare names such as `Array` and `Document` directly; they
    /// must not acquire the synthetic source-file module prefix used for npm
    /// modules.  The small synthetic `global` owner remains only to give
    /// top-level members a stable owner identity.
    fn collect_global(&mut self, root: Node<'_>) {
        self.global_scope = true;
        self.collect(root);
    }

    fn visit<'tree>(
        &mut self,
        pending: PendingDeclaration<'tree>,
        stack: &mut Vec<PendingDeclaration<'tree>>,
    ) {
        let PendingDeclaration {
            node,
            owner_name,
            owner_id,
            exported,
            ambient,
        } = pending;
        match node.kind() {
            "export_statement" => {
                if is_default_export(node)
                    && (owner_name != self.root_module_name || default_export_local(node).is_none())
                {
                    self.diagnostics.warning(
                        "typescript.default_export.unsupported",
                        Some(self.artifact_path.clone()),
                        "default export has no supported local declaration identity",
                    );
                }
                if let Some(declaration) = node.child_by_field_name("declaration") {
                    stack.push(PendingDeclaration {
                        node: declaration,
                        owner_name,
                        owner_id,
                        exported: true,
                        ambient,
                    });
                } else if node.child_by_field_name("source").is_some() {
                    self.diagnostics.warning(
                        "typescript.reexport.unresolved",
                        Some(self.artifact_path.clone()),
                        "declaration re-export has no locally resolvable declaration",
                    );
                } else if is_export_assignment(node) {
                    self.diagnostics.warning(
                        "typescript.export_assignment.unsupported",
                        Some(self.artifact_path.clone()),
                        "declaration uses `export =`, which replaces the module's export shape",
                    );
                }
            }
            "import_alias" if exported => {
                self.diagnostics.warning(
                    "typescript.export_import.unsupported",
                    Some(self.artifact_path.clone()),
                    "exported import alias requires a target this declaration producer cannot resolve",
                );
            }
            "ambient_declaration" | "statement_block" => {
                let exported = exported || is_global_ambient_declaration(node);
                push_named_children_reversed_as(node, stack, |declaration| PendingDeclaration {
                    node: declaration,
                    owner_name: owner_name.clone(),
                    owner_id: owner_id.clone(),
                    exported,
                    ambient: true,
                });
            }
            "class_declaration"
            | "abstract_class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "type_alias_declaration" => {
                if exported
                    || (owner_name == self.root_module_name
                        && self.node_is_explicitly_exported(node))
                {
                    self.collect_type_declaration(node, &owner_name, stack, ambient);
                }
            }
            // `namespace N {}` and `module N {}` (the grammar's `internal_module`
            // and `module`) declare the same namespace; `module 'name' {}`
            // declares an ambient external module.
            "internal_module" | "module" => {
                if exported || (ambient && is_global_internal_module(node, self.source)) {
                    self.collect_module(node, &owner_name, stack);
                }
            }
            "function_declaration" | "function_signature" => {
                if exported
                    || (owner_name == self.root_module_name
                        && self.node_is_explicitly_exported(node))
                {
                    self.collect_callable(node, &owner_id, MemberKind::Function, true);
                }
            }
            "lexical_declaration" | "variable_declaration" => {
                self.collect_variables(node, &owner_id, exported);
            }
            _ => {}
        }
    }

    fn collect_type_declaration<'tree>(
        &mut self,
        node: Node<'tree>,
        owner_name: &str,
        stack: &mut Vec<PendingDeclaration<'tree>>,
        ambient: bool,
    ) {
        let Some(short_name) = field_text(node, "name", self.source) else {
            return;
        };
        let name = self.qualified_name(owner_name, &short_name);
        let kind = match node.kind() {
            "interface_declaration" => TypeKind::Interface,
            "enum_declaration" => TypeKind::Enum,
            "type_alias_declaration" => TypeKind::TypeAlias,
            _ => TypeKind::Class,
        };
        let type_parameters = type_parameters(node, self.source);
        let hierarchy = typescript_hierarchy(node, self.source, self.limits.max_signature_depth);
        let Some(type_id) = self.add_type(&name, kind, node, type_parameters, hierarchy) else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        for index in (0..body.named_child_count()).rev() {
            let Some(child) = body.named_child(index) else {
                continue;
            };
            match child.kind() {
                "method_definition" | "method_signature" | "abstract_method_signature" => {
                    self.collect_callable(child, &type_id, MemberKind::Method, false);
                }
                "public_field_definition" | "property_signature" | "index_signature" => {
                    self.collect_property(child, &type_id);
                }
                "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "internal_module" => stack.push(PendingDeclaration {
                    node: child,
                    owner_name: name.clone(),
                    owner_id: type_id.clone(),
                    exported: true,
                    ambient,
                }),
                _ => {}
            }
        }
    }

    fn collect_module<'tree>(
        &mut self,
        node: Node<'tree>,
        owner_name: &str,
        stack: &mut Vec<PendingDeclaration<'tree>>,
    ) {
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let name = if name_node.kind() == "string" {
            // `declare module 'name' { ... }` names a module by its import
            // specifier, never by its lexical owner. When the specifier is the
            // module this entry file is imported as, the block is that
            // module's body (the shape dts-buddy emits). Any other specifier,
            // such as `'*.svg'` or another package, declares a different
            // module. That module is outside this pack's activation scope, so
            // skipping it leaves this pack's own surface complete.
            let specifier = static_string_literal_fragment(name_node)
                .map(|fragment| node_text(fragment, self.source));
            if specifier != Some(self.root_module_name.as_str()) {
                return;
            }
            self.root_module_name.clone()
        } else {
            let short_name = node_text(name_node, self.source);
            if (self.global_scope && owner_name == self.root_module_name)
                || short_name == self.root_module_name
            {
                short_name.to_owned()
            } else {
                format!("{owner_name}.{short_name}")
            }
        };
        let Some(module_id) = self.add_type(&name, TypeKind::Module, node, Vec::new(), Vec::new())
        else {
            return;
        };
        let Some(body) = node.child_by_field_name("body") else {
            return;
        };
        let container = body.child_by_field_name("body").unwrap_or(body);
        // TypeScript exports every declaration of an ambient module or
        // namespace body implicitly, unless the body has its own export
        // clause or export assignment (for example a trailing `export {};`).
        // Then only `export`-marked declarations and the clause's names are
        // exported.
        let has_export_clause = named_children_iter(container).any(|statement| {
            statement.kind() == "export_statement"
                && statement.child_by_field_name("declaration").is_none()
        });
        if name == self.root_module_name {
            for (local, exported_names) in explicit_export_aliases(container, self.source) {
                let aliases = self.export_aliases.entry(local).or_default();
                for exported in exported_names {
                    if !aliases.contains(&exported) {
                        aliases.push(exported);
                    }
                }
            }
        }
        push_named_children_reversed_as(container, stack, |child| PendingDeclaration {
            node: child,
            owner_name: name.clone(),
            owner_id: module_id.clone(),
            exported: !has_export_clause,
            ambient: true,
        });
    }

    fn qualified_name(&self, owner_name: &str, short_name: &str) -> String {
        if self.global_scope && owner_name == self.root_module_name {
            short_name.to_owned()
        } else {
            format!("{owner_name}.{short_name}")
        }
    }

    fn collect_callable(
        &mut self,
        node: Node<'_>,
        owner_id: &str,
        default_kind: MemberKind,
        is_static: bool,
    ) {
        let Some(name) = field_text(node, "name", self.source) else {
            return;
        };
        let member_kind = if name == "constructor" {
            MemberKind::Constructor
        } else {
            default_kind
        };
        let signature = callable_signature(node, self.source, self.limits.max_signature_depth);
        self.add_member(
            owner_id,
            MemberDraft {
                name,
                member_kind,
                visibility: visibility(node, self.source),
                is_static,
                signature,
            },
            node,
        );
    }

    fn collect_property(&mut self, node: Node<'_>, owner_id: &str) {
        let name = field_text(node, "name", self.source).unwrap_or_else(|| "[]".to_owned());
        let signature = node.child_by_field_name("type").map(|node| Signature {
            bounds: None,
            type_parameters: Vec::new(),
            parameters: Vec::new(),
            returns: Some(type_ref(node, self.source, self.limits.max_signature_depth)),
        });
        self.add_member(
            owner_id,
            MemberDraft {
                name,
                member_kind: MemberKind::Property,
                visibility: visibility(node, self.source),
                is_static: false,
                signature,
            },
            node,
        );
    }

    fn collect_variables(&mut self, node: Node<'_>, owner_id: &str, exported: bool) {
        let mut stack = vec![node];
        while let Some(candidate) = stack.pop() {
            if candidate.kind() == "variable_declarator" {
                let Some(name) = field_text(candidate, "name", self.source) else {
                    continue;
                };
                if !exported && !self.export_aliases.contains_key(&name) {
                    continue;
                }
                let signature = candidate.child_by_field_name("type").map(|node| Signature {
                    bounds: None,
                    type_parameters: Vec::new(),
                    parameters: Vec::new(),
                    returns: Some(type_ref(node, self.source, self.limits.max_signature_depth)),
                });
                self.add_member(
                    owner_id,
                    MemberDraft {
                        name,
                        member_kind: MemberKind::Constant,
                        visibility: Visibility::Public,
                        is_static: true,
                        signature,
                    },
                    candidate,
                );
                continue;
            }
            push_named_children_reversed(candidate, &mut stack);
        }
    }

    fn add_type(
        &mut self,
        name: &str,
        type_kind: TypeKind,
        node: Node<'_>,
        type_parameters: Vec<String>,
        hierarchy: Vec<HierarchyFact>,
    ) -> Option<String> {
        if let Some(&index) = self.type_index_by_name.get(name) {
            let existing = &mut self.types[index];
            // A class that shares a name with an interface, or a class or enum
            // that shares a name with a namespace, takes over the merged kind,
            // so the merged type is the value declaration in either source
            // order. Its type parameters, locator, and abstractness come from
            // that declaration.
            if matches!(
                (existing.type_kind, type_kind),
                (TypeKind::Module, TypeKind::Class | TypeKind::Enum)
                    | (TypeKind::Interface, TypeKind::Class)
            ) {
                existing.type_kind = type_kind;
                existing.type_parameters = type_parameters;
                existing.locator = source_locator(&self.artifact_path, name, node);
                existing.is_abstract = node.kind() == "abstract_class_declaration";
            } else if existing.type_kind != type_kind
                && !matches!(
                    (existing.type_kind, type_kind),
                    (TypeKind::Class | TypeKind::Enum, TypeKind::Module)
                        | (TypeKind::Class, TypeKind::Interface)
                )
            {
                self.diagnostics.warning(
                    "typescript.declaration.merge",
                    Some(self.artifact_path.clone()),
                    format!("declaration merge for {name} has incompatible kinds"),
                );
            }
            for relation in hierarchy {
                if !existing.hierarchy.contains(&relation) {
                    existing.hierarchy.push(relation);
                }
            }
            return Some(existing.id.clone());
        }
        if !self.take_record() {
            return None;
        }
        let id = type_declaration_id(TypeIdentity {
            ecosystem: "npm",
            name,
        });
        self.type_index_by_name
            .insert(name.to_owned(), self.types.len());
        self.types.push(TypeFact {
            type_parameter_kinds: Vec::new(),
            alias_target: None,
            tuple_fields: None,
            implemented_traits_complete: false,
            generic_trait_impls_complete: false,
            jvm_inventory: None,
            jvm_hierarchy_only: None,
            type_parameter_defaults: Vec::new(),
            implemented_traits: Vec::new(),
            generic_trait_impls: Vec::new(),
            runtime_bases: None,
            ambient_use: None,
            id: id.clone(),
            name: name.to_owned(),
            type_kind,
            visibility: Visibility::Public,
            is_abstract: node.kind() == "abstract_class_declaration",
            is_final: None,
            is_sealed: false,
            callable_surface_complete: false,
            has_explicit_type_terms: false,
            type_parameters,
            type_parameter_constraints: Vec::new(),
            enclosing_type_parameters: Vec::new(),
            declaration_type_parameter_bounds: None,
            underlying_type: None,
            value_semantics: None,
            embedded_types: Vec::new(),
            hierarchy,
            aliases: Vec::new(),
            extension_surfaces: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: source_locator(&self.artifact_path, name, node),
        });
        Some(id)
    }

    fn add_member(&mut self, owner_id: &str, draft: MemberDraft, node: Node<'_>) {
        if !self.take_record() {
            return;
        }
        let parameter_types = draft
            .signature
            .as_ref()
            .map(|signature| {
                signature
                    .parameters
                    .iter()
                    .map(|parameter| parameter.r#type.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let id = member_declaration_id(MemberIdentity {
            owner_id,
            kind: draft.member_kind,
            is_static: draft.is_static,
            parameter_arity: parameter_types.len(),
            name: &draft.name,
            generic_arity: draft
                .signature
                .as_ref()
                .map_or(0, |signature| signature.type_parameters.len()),
            parameter_types: &parameter_types,
            parameter_variadics: &[],
            extension_receiver: None,
            method_type_parameters: &[],
            type_parameter_bounds: &[],
            return_type: draft
                .signature
                .as_ref()
                .and_then(|signature| signature.returns.as_ref()),
        });
        self.members.push(MemberFact {
            target_independent: None,
            inherent_impl_self_arguments: None,
            inherent_impl_bounds: None,
            implemented_trait: None,
            self_form: None,
            non_overridable: None,
            ambient_use: None,
            value_type: None,
            proxied_type: None,
            id,
            owner: owner_id.to_owned(),
            name: draft.name.clone(),
            member_kind: draft.member_kind,
            visibility: draft.visibility,
            is_static: draft.is_static,
            is_abstract: false,
            is_virtual: draft.member_kind == MemberKind::Method && !draft.is_static,
            implicit_operation: None,
            explicit_operation: None,
            callable_family_complete: false,
            exact_return_classes: Vec::new(),
            signature: draft.signature,
            receiver: None,
            extension_receiver: None,
            extension_receiver_constraints: Vec::new(),
            aliases: Vec::new(),
            rust_stability: None,
            guard: None,
            locator: source_locator(&self.artifact_path, &draft.name, node),
        });
    }

    fn take_record(&mut self) -> bool {
        if self.remaining_records == 0 {
            self.record_limit_hit = true;
            return false;
        }
        self.remaining_records -= 1;
        true
    }

    fn node_is_explicitly_exported(&self, node: Node<'_>) -> bool {
        field_text(node, "name", self.source)
            .is_some_and(|name| self.export_aliases.contains_key(&name))
    }

    fn resolve_local_hierarchy_ids(&mut self) {
        let mut ids_by_name = HashMap::default();
        let mut ids_by_short_name: HashMap<String, Option<String>> = HashMap::default();
        for fact in &self.types {
            ids_by_name.insert(fact.name.clone(), fact.id.clone());
            let short_name = fact
                .name
                .rsplit('.')
                .next()
                .unwrap_or(&fact.name)
                .to_owned();
            ids_by_short_name
                .entry(short_name)
                .and_modify(|id| *id = None)
                .or_insert_with(|| Some(fact.id.clone()));
        }
        for fact in &mut self.types {
            for hierarchy in &mut fact.hierarchy {
                let TypeRef::Named {
                    name,
                    arguments,
                    nullable,
                } = &hierarchy.target
                else {
                    continue;
                };
                let target_id = ids_by_name
                    .get(name)
                    .cloned()
                    .or_else(|| ids_by_short_name.get(name).and_then(Clone::clone));
                if let Some(id) = target_id {
                    hierarchy.target = TypeRef::Declared {
                        id,
                        arguments: arguments.clone(),
                        nullable: *nullable,
                    };
                }
            }
        }
    }

    fn apply_export_aliases(&mut self, root_id: &str) {
        for (local_name, exported_names) in &self.export_aliases {
            let qualified_local = format!("{}.{}", self.root_module_name, local_name);
            let mut represented = false;
            if let Some(&index) = self.type_index_by_name.get(&qualified_local) {
                represented = true;
                let aliases = &mut self.types[index].aliases;
                for exported_name in exported_names {
                    aliases.push(exported_name.clone());
                    aliases.push(format!("{}.{}", self.root_module_name, exported_name));
                }
            }
            for member in self.members.iter_mut().filter(|member| {
                member.owner == root_id && member.name.as_str() == local_name.as_str()
            }) {
                represented = true;
                for exported_name in exported_names {
                    member.aliases.push(exported_name.clone());
                    member
                        .aliases
                        .push(format!("{}.{}", self.root_module_name, exported_name));
                }
            }
            if !represented && exported_names.iter().any(|name| name == "default") {
                self.diagnostics.warning(
                    "typescript.default_export.unresolved",
                    Some(self.artifact_path.clone()),
                    format!(
                        "default export target {local_name} has no collected local declaration"
                    ),
                );
            }
        }
    }
}

fn explicit_export_aliases(root: Node<'_>, source: &str) -> HashMap<String, Vec<String>> {
    let mut aliases = HashMap::default();
    for statement in named_children_iter(root) {
        if statement.kind() != "export_statement" {
            continue;
        }
        if is_default_export(statement) {
            if let Some(local) = default_export_local(statement) {
                aliases
                    .entry(node_text(local, source).to_owned())
                    .or_insert_with(Vec::new)
                    .push("default".to_owned());
            }
            continue;
        }
        if statement.child_by_field_name("declaration").is_some()
            || statement.child_by_field_name("source").is_some()
        {
            continue;
        }
        let mut stack = vec![statement];
        while let Some(node) = stack.pop() {
            if node.kind() == "export_specifier" {
                let local = node
                    .child_by_field_name("name")
                    .or_else(|| node.named_child(0))
                    .map(|name| node_text(name, source).trim().to_owned())
                    .filter(|name| !name.is_empty());
                let exported = node
                    .child_by_field_name("alias")
                    .map(|alias| node_text(alias, source).trim().to_owned())
                    .filter(|alias| !alias.is_empty());
                if let Some(local) = local {
                    let exported = exported.unwrap_or_else(|| local.clone());
                    let exported_names = aliases.entry(local).or_insert_with(Vec::new);
                    if !exported_names.contains(&exported) {
                        exported_names.push(exported);
                    }
                }
                continue;
            }
            push_named_children_reversed(node, &mut stack);
        }
    }
    aliases
}

// Read the grammar's keyword and fields, never declaration source text.
fn is_default_export(node: Node<'_>) -> bool {
    (0..node.child_count())
        .filter_map(|index| node.child(index))
        .any(|child| child.kind() == "default")
}

fn default_export_local(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("declaration")
        .and_then(|declaration| declaration.child_by_field_name("name"))
        .or_else(|| {
            node.child_by_field_name("value")
                .filter(|value| value.kind() == "identifier")
        })
}

/// Whether an `export_statement` is a TypeScript export assignment (`export = X`).
///
/// An export assignment republishes one declaration as the module's entire
/// export shape, so `import { member } from 'pkg'` reaches `X`'s members rather
/// than the module's. This producer records declarations under their own names
/// and cannot express that re-rooting, so the surface it emits would answer a
/// named import wrongly. Reporting it keeps the pack partial, which stops a
/// consumer from proving a name absent from a shape the pack never had.
///
/// The grammar gives an export assignment no `declaration`, `source` or `value`
/// field; its `=` token is what separates it from a re-export clause.
fn is_export_assignment(node: Node<'_>) -> bool {
    (0..node.child_count())
        .filter_map(|index| node.child(index))
        .any(|child| child.kind() == "=")
}

fn is_global_ambient_declaration(node: Node<'_>) -> bool {
    node.kind() == "ambient_declaration"
        && (0..node.child_count()).any(|index| {
            node.child(index)
                .is_some_and(|child| child.kind() == "global")
        })
}

fn field_text(node: Node<'_>, field: &str, source: &str) -> Option<String> {
    node.child_by_field_name(field)
        .map(|child| node_text(child, source).trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn type_parameters(node: Node<'_>, source: &str) -> Vec<String> {
    let Some(parameters) = node.child_by_field_name("type_parameters") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        if let Some(name) = parameter
            .child_by_field_name("name")
            .or_else(|| parameter.named_child(0))
        {
            let name = node_text(name, source).trim();
            if !name.is_empty() {
                result.push(name.to_owned());
            }
        }
    }
    result
}

fn callable_signature(node: Node<'_>, source: &str, max_depth: usize) -> Option<Signature> {
    let parameters = node.child_by_field_name("parameters")?;
    let mut parsed_parameters = Vec::new();
    let mut cursor = parameters.walk();
    for parameter in parameters.named_children(&mut cursor) {
        let name_node = parameter
            .child_by_field_name("pattern")
            .or_else(|| parameter.child_by_field_name("name"));
        let variadic = name_node.is_some_and(|name| name.kind() == "rest_pattern")
            || parameter.kind() == "rest_pattern";
        // A parameter has a name only when its pattern binds one identifier.
        // A destructuring pattern such as `{ file, sourceRoot }` binds several
        // names and gives the parameter itself none, so the parameter stays
        // unnamed rather than carrying the pattern's source text.
        let bound_identifier = name_node.and_then(|name| {
            let binding = if name.kind() == "rest_pattern" {
                name.named_child(0)?
            } else {
                name
            };
            matches!(binding.kind(), "identifier" | "this").then_some(binding)
        });
        let parameter_name = bound_identifier.map(|name| node_text(name, source).to_owned());
        let parameter_type = parameter
            .child_by_field_name("type")
            .map(|node| type_ref(node, source, max_depth))
            .unwrap_or_else(|| named_type("unknown".to_owned()));
        parsed_parameters.push(Parameter {
            name: parameter_name,
            r#type: parameter_type,
            optional: parameter.kind() == "optional_parameter",
            variadic,
            role: None,
            passing_mode: Default::default(),
        });
    }
    Some(Signature {
        bounds: None,
        type_parameters: type_parameters(node, source),
        parameters: parsed_parameters,
        returns: node
            .child_by_field_name("return_type")
            .map(|node| type_ref(node, source, max_depth)),
    })
}

fn typescript_hierarchy(node: Node<'_>, source: &str, max_depth: usize) -> Vec<HierarchyFact> {
    let mut hierarchy = Vec::new();
    let mut stack = vec![node];
    while let Some(candidate) = stack.pop() {
        if matches!(candidate.kind(), "class_body" | "object_type") {
            continue;
        }
        let hierarchy_kind = match candidate.kind() {
            "extends_type_clause" => Some(HierarchyKind::Extends),
            "implements_clause" => Some(HierarchyKind::Implements),
            _ => None,
        };
        if let Some(hierarchy_kind) = hierarchy_kind {
            let mut cursor = candidate.walk();
            for target in candidate.named_children(&mut cursor) {
                hierarchy.push(HierarchyFact {
                    hierarchy_kind,
                    target: type_ref(target, source, max_depth),
                    declaration_ordinal: None,
                });
            }
            continue;
        }
        push_named_children_reversed(candidate, &mut stack);
    }
    hierarchy
}

fn type_ref(node: Node<'_>, source: &str, remaining_depth: usize) -> TypeRef {
    if remaining_depth == 0 {
        return named_type("unknown".to_owned());
    }
    match node.kind() {
        "type_annotation" | "parenthesized_type" => node
            .named_child(0)
            .map(|child| type_ref(child, source, remaining_depth - 1))
            .unwrap_or_else(|| named_type("unknown".to_owned())),
        "array_type" => node
            .named_child(0)
            .map(|element| TypeRef::Array {
                element: Box::new(type_ref(element, source, remaining_depth - 1)),
            })
            .unwrap_or_else(|| TypeRef::Array {
                element: Box::new(named_type("unknown".to_owned())),
            }),
        "tuple_type" => {
            let mut cursor = node.walk();
            let elements = node
                .named_children(&mut cursor)
                .filter(|element| !element.is_extra())
                .map(|element| type_ref(element, source, remaining_depth - 1))
                .collect::<Vec<_>>();
            // The semantic model has no empty tuple, so `[]` takes the same
            // `unknown` stand-in as the other type forms it cannot express.
            if elements.is_empty() {
                named_type("unknown".to_owned())
            } else {
                TypeRef::Tuple { elements }
            }
        }
        "function_type" | "constructor_type" => {
            let parameters = callable_signature(node, source, remaining_depth - 1)
                .map(|signature| signature.parameters)
                .unwrap_or_default();
            let result = node
                .child_by_field_name("return_type")
                .map(|result| type_ref(result, source, remaining_depth - 1))
                .unwrap_or_else(|| named_type("unknown".to_owned()));
            TypeRef::Function {
                parameters,
                result: Some(Box::new(result)),
            }
        }
        "generic_type" => {
            let name_node = node
                .child_by_field_name("name")
                .or_else(|| node.named_child(0));
            let name = name_node
                .filter(|name| {
                    matches!(
                        name.kind(),
                        "type_identifier" | "identifier" | "nested_type_identifier"
                    )
                })
                .map(|name| node_text(name, source).trim().to_owned())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "unknown".to_owned());
            let arguments = node
                .child_by_field_name("type_arguments")
                .map(|arguments| {
                    let mut cursor = arguments.walk();
                    arguments
                        .named_children(&mut cursor)
                        .map(|argument| type_ref(argument, source, remaining_depth - 1))
                        .collect()
                })
                .unwrap_or_default();
            TypeRef::Named {
                name,
                arguments,
                nullable: false,
            }
        }
        "type_identifier" | "identifier" | "nested_type_identifier" | "predefined_type" => {
            named_type(node_text(node, source).trim().to_owned())
        }
        "literal_type"
        | "object_type"
        | "union_type"
        | "intersection_type"
        | "indexed_access_type"
        | "lookup_type"
        | "type_query" => named_type("unknown".to_owned()),
        _ => named_type("unknown".to_owned()),
    }
}

fn named_type(name: String) -> TypeRef {
    let name = if name.is_empty() || name.chars().any(char::is_whitespace) {
        "unknown".to_owned()
    } else {
        name
    };
    TypeRef::named(name)
}

fn visibility(node: Node<'_>, source: &str) -> Visibility {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "accessibility_modifier" {
            return brokk_bifrost_analysis::analyzer::common::visibility_from_modifier_text(
                node_text(child, source),
            );
        }
    }
    Visibility::Public
}

fn source_locator(path: &str, name: &str, node: Node<'_>) -> Locator {
    Locator::Source {
        path: path.to_owned(),
        symbol: Some(format!("{name}@{}:{}", node.start_byte(), node.end_byte())),
    }
}

fn finish_typescript_production(
    request: &ArtifactProductionRequest,
    artifact_sha256: &str,
    types: Vec<TypeFact>,
    members: Vec<MemberFact>,
    mut diagnostics: BoundedProducerDiagnostics,
) -> ArtifactProduction {
    if types.len() == 1 && members.is_empty() {
        diagnostics.error(
            "typescript.declaration.no_external_declarations",
            Some(request.path.display().to_string()),
            "declaration file contains no exported or ambient declarations",
        );
    }
    let (diagnostics, suppressed_diagnostics) = diagnostics.finish();
    let has_declarations = types.len() > 1 || !members.is_empty();
    let shard = AuthoredShard {
        id: "declarations.typescript.external".to_owned(),
        activation: request.activation.clone(),
        payload: AuthoredPayload::DeclarationFacts {
            assembly_identity: None,
            type_forwards: Vec::new(),
            types,
            members,
            relations: Vec::new(),
        },
        runtime_values: None,
        runtime_contracts: None,
        collection_flows: None,
        deferred_yields: None,
        conditional_type_refinements: None,
        callable_values: None,
        macro_effects: None,
    };
    let shards = if has_declarations {
        vec![shard]
    } else {
        Vec::new()
    };
    producer::finish_authored_pack_production(
        request,
        artifact_sha256,
        "bifrost-typescript-declaration",
        "typescript",
        diagnostics,
        suppressed_diagnostics,
        shards,
    )
}

fn js_ts_dependency_production_request(
    dependency: &ResolvedDependency,
) -> ArtifactProductionRequest {
    ArtifactProductionRequest {
        path: PathBuf::new(),
        artifact_kind: ExternalArtifactKind::TypeScriptDeclarationFile,
        pack_id: "bifrost.external.typescript".to_owned(),
        pack_version: env!("CARGO_PKG_VERSION").to_owned(),
        ecosystem: dependency.evidence.ecosystem.clone(),
        compatibility: Compatibility {
            bifrost: None,
            toolchains: Vec::new(),
        },
        activation: vec![ActivationSelector {
            production_input_digest: None,
            package: dependency
                .evidence
                .package
                .as_ref()
                .map(|coordinate| NameSelector {
                    name: coordinate.name.clone(),
                    version: coordinate
                        .version
                        .as_ref()
                        .map(|version| format!("={version}")),
                }),
            module: dependency
                .evidence
                .module
                .as_ref()
                .map(|coordinate| NameSelector {
                    name: coordinate.name.clone(),
                    version: coordinate
                        .version
                        .as_ref()
                        .map(|version| format!("={version}")),
                }),
            toolchain: None,
            targets: Vec::new(),
            configurations: Vec::new(),
            artifact_sha256: None,
        }],
        provenance: Provenance {
            rust_artifact_approximation: None,
            source: "exact local npm declaration dependency".to_owned(),
            revision: dependency
                .evidence
                .package
                .as_ref()
                .and_then(|coordinate| coordinate.version.as_ref())
                .map(ToString::to_string),
        },
        license: "NOASSERTION".to_owned(),
        safety: Safety {
            generated_code_only: false,
            review_required: false,
        },
    }
}

fn typescript_library_production_request(
    dependency: &ResolvedDependency,
) -> ArtifactProductionRequest {
    ArtifactProductionRequest {
        path: PathBuf::new(),
        artifact_kind: ExternalArtifactKind::TypeScriptLibrarySet,
        pack_id: TYPESCRIPT_STDLIB_PACK_ID.to_owned(),
        pack_version: TYPESCRIPT_STDLIB_VERSION.to_owned(),
        ecosystem: "npm".to_owned(),
        compatibility: Compatibility {
            bifrost: None,
            toolchains: Vec::new(),
        },
        activation: vec![ActivationSelector {
            production_input_digest: None,
            package: Some(NameSelector {
                name: TYPESCRIPT_STDLIB_PACKAGE.to_owned(),
                version: Some(format!("={TYPESCRIPT_STDLIB_VERSION}")),
            }),
            module: None,
            toolchain: None,
            targets: Vec::new(),
            configurations: dependency
                .evidence
                .configuration
                .clone()
                .into_iter()
                .collect(),
            artifact_sha256: None,
        }],
        provenance: Provenance {
            rust_artifact_approximation: None,
            source: "official TypeScript npm package".to_owned(),
            revision: Some(TYPESCRIPT_STDLIB_VERSION.to_owned()),
        },
        license: "Apache-2.0".to_owned(),
        safety: Safety {
            generated_code_only: false,
            review_required: true,
        },
    }
}

fn failed_loaded_production(
    code: &str,
    message: &str,
    artifact_sha256: &str,
    limits: &ArtifactProducerLimits,
) -> ArtifactProduction {
    let mut production = failed_artifact_production(code, message, limits);
    production.artifact_sha256 = Some(artifact_sha256.to_owned());
    production
}

fn resolve_locked_package(
    project: &dyn Project,
    lockfile: &Path,
    lock_path: &str,
    lock_entry: &Value,
    approved_roots: &[PathBuf],
    max_manifest_bytes: u64,
) -> Result<Vec<ResolvedDependency>, NpmDiagnostic> {
    let dependency_hint = lock_entry
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let failure = |code, message: String| NpmDiagnostic {
        code,
        dependency_id: dependency_hint.clone(),
        location: Some(lock_path.to_owned()),
        message,
    };
    let Some(relative_package_path) = safe_lock_package_path(lock_path) else {
        return Err(failure(
            "npm.package.path",
            "lockfile package path is not a safe installed node_modules path".to_owned(),
        ));
    };
    let lock_parent = lockfile.parent().unwrap_or_else(|| Path::new("."));
    let package_base = if project.host_external_context().is_some() {
        let relative = lock_parent.strip_prefix(project.root()).map_err(|_| {
            failure(
                "npm.package.path",
                "lockfile is outside the workspace".to_owned(),
            )
        })?;
        resolve_host_external_path(project, relative).ok_or_else(|| {
            failure(
                "npm.external.unavailable",
                "host root is unavailable".to_owned(),
            )
        })?
    } else {
        lock_parent.to_path_buf()
    };
    let package_path = package_base.join(relative_package_path);
    let canonical_package = package_path.canonicalize();
    report_path_observation(
        &package_path,
        PathObservationOp::Canonicalize,
        &canonicalize_observation(&canonical_package),
    );
    let canonical_package = canonical_package.map_err(|error| {
        failure(
            "npm.package.missing",
            format!(
                "installed package directory is unavailable: {:?}",
                error.kind()
            ),
        )
    })?;
    if !is_canonical_spelling(&package_path, &canonical_package) {
        refuse_external_discovery_reads();
    }
    if !approved_roots
        .iter()
        .any(|approved| canonical_package.starts_with(approved))
    {
        return Err(failure(
            "npm.package.outside_root",
            "installed package is outside the approved node_modules roots".to_owned(),
        ));
    }

    let manifest_path = canonical_package.join("package.json");
    let manifest = read_json_bounded(&manifest_path, max_manifest_bytes)
        .map_err(|message| failure("npm.package.manifest", message))?;
    let name = manifest
        .get("name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| failure("npm.package.identity", "package name is missing".to_owned()))?;
    let version_text = manifest
        .get("version")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            failure(
                "npm.package.identity",
                "package version is missing".to_owned(),
            )
        })?;
    let version = Version::parse(version_text).map_err(|_| {
        failure(
            "npm.package.version",
            format!("package version is not exact semantic version evidence: {version_text}"),
        )
    })?;
    let locked_version = lock_entry
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            failure(
                "npm.lockfile.version",
                "lockfile package entry has no exact version".to_owned(),
            )
        })?;
    if locked_version != version_text {
        return Err(failure(
            "npm.package.version_mismatch",
            format!(
                "installed package version {version_text} does not match locked version {locked_version}"
            ),
        ));
    }
    if let Some(locked_name) = lock_entry.get("name").and_then(Value::as_str)
        && locked_name != name
    {
        return Err(failure(
            "npm.package.name_mismatch",
            format!("installed package name {name} does not match locked name {locked_name}"),
        ));
    }

    if name == TYPESCRIPT_STDLIB_PACKAGE && version_text == TYPESCRIPT_STDLIB_VERSION {
        let config_path = lockfile
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("tsconfig.json");
        let selection = effective_library_selection_for_project_config_with_reads(
            project,
            &config_path,
            &mut Default::default(),
        );
        let activation = typescript_activation_from_selection(selection);
        // The core config resolver follows extends and probes paths internally.
        // Its reads have no external discovery recorder here.
        refuse_external_discovery_reads();
        if !activation.selection.is_complete() || activation.evidence.is_empty() {
            return Err(failure(
                TYPESCRIPT_LIBRARY_ACTIVATION_DIAGNOSTIC,
                activation.diagnostics.join("; "),
            ));
        }
        let provenance = vec![
            DependencyProvenance {
                key: "lockfile_format".to_owned(),
                value: "npm-packages-v2".to_owned(),
            },
            DependencyProvenance {
                key: "lockfile_entry".to_owned(),
                value: lock_path.to_owned(),
            },
            DependencyProvenance {
                key: "package".to_owned(),
                value: name.to_owned(),
            },
            DependencyProvenance {
                key: "version".to_owned(),
                value: version_text.to_owned(),
            },
        ];
        let selected_libraries = activation.selection.libraries().to_vec();
        return Ok(selected_libraries
            .into_iter()
            .map(|library| {
                let evidence = SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "typescript".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: Some(CatalogCoordinate {
                        name: TYPESCRIPT_STDLIB_PACKAGE.to_owned(),
                        version: Some(version.clone()),
                    }),
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: Some(format!("typescript-lib:{library}")),
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                };
                ResolvedDependency {
                    id: format!(
                        "npm:{name}@{version_text}:{}",
                        evidence.configuration.as_deref().unwrap_or("stdlib")
                    ),
                    evidence,
                    provenance: provenance.clone(),
                    artifacts: Vec::new(),
                    scope: DependencyScope::Unknown,
                    declared_by: None,
                }
            })
            .collect());
    }

    let entries = declaration_entries(name, &manifest, &canonical_package)
        .map_err(|message| failure("npm.declarations.incomplete", message))?;
    let integrity = lock_entry.get("integrity").and_then(Value::as_str);
    Ok(entries
        .into_iter()
        .map(|entry| {
            let mut provenance = vec![
                DependencyProvenance {
                    key: "lockfile_format".to_owned(),
                    value: "npm-packages-v2".to_owned(),
                },
                DependencyProvenance {
                    key: "lockfile_entry".to_owned(),
                    value: lock_path.to_owned(),
                },
                DependencyProvenance {
                    key: "package".to_owned(),
                    value: name.to_owned(),
                },
                DependencyProvenance {
                    key: "version".to_owned(),
                    value: version_text.to_owned(),
                },
                DependencyProvenance {
                    key: "declaration_route".to_owned(),
                    value: entry.route.clone(),
                },
                DependencyProvenance {
                    key: "declaration_path".to_owned(),
                    value: slash_path(&entry.relative_path),
                },
            ];
            if let Some(integrity) = integrity {
                provenance.push(DependencyProvenance {
                    key: "integrity".to_owned(),
                    value: integrity.to_owned(),
                });
            }
            ResolvedDependency {
                id: format!("npm:{name}@{version_text}:{}", entry.module),
                evidence: SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "typescript".to_owned(),
                    ecosystem: "npm".to_owned(),
                    package: Some(CatalogCoordinate {
                        name: name.to_owned(),
                        version: Some(version.clone()),
                    }),
                    module: Some(CatalogCoordinate {
                        name: entry.module,
                        version: None,
                    }),
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                },
                provenance,
                artifacts: vec![
                    ResolvedDependencyArtifact::file(
                        DependencyArtifactRole::Metadata,
                        ExternalArtifactKind::NpmPackageManifest,
                        manifest_path.clone(),
                    ),
                    ResolvedDependencyArtifact::file(
                        DependencyArtifactRole::Declarations,
                        ExternalArtifactKind::TypeScriptDeclarationFile,
                        canonical_package.join(entry.relative_path),
                    ),
                ],
                scope: DependencyScope::Unknown,
                declared_by: None,
            }
        })
        .collect())
}

fn declaration_entries(
    package_name: &str,
    manifest: &Value,
    package_root: &Path,
) -> Result<Vec<DeclarationEntry>, String> {
    let imported_name = declaration_import_name(package_name);
    let mut entries = Vec::new();
    let root_declaration = ["types", "typings"].into_iter().find_map(|field| {
        manifest
            .get(field)
            .and_then(Value::as_str)
            .map(|path| (field, path))
    });
    if let Some((field, path)) = root_declaration {
        entries.push(DeclarationEntry {
            module: imported_name.clone(),
            relative_path: declaration_path(path)?,
            route: field.to_owned(),
        });
    }
    if let Some(exports) = manifest.get("exports") {
        collect_export_entries(
            &imported_name,
            exports,
            root_declaration.is_some(),
            &mut entries,
        )?;
    }
    if entries.is_empty() {
        let conventional = PathBuf::from("index.d.ts");
        if report_file_probe(&package_root.join(&conventional), 1024 * 1024) {
            entries.push(DeclarationEntry {
                module: imported_name,
                relative_path: conventional,
                route: "index.d.ts".to_owned(),
            });
        }
    }
    entries.sort();
    entries.dedup_by(|left, right| left.module == right.module);
    if entries.is_empty() {
        return Err("package has no proven declaration entry point".to_owned());
    }
    for entry in &entries {
        let path = package_root.join(&entry.relative_path);
        let canonical = path.canonicalize();
        report_path_observation(
            &path,
            PathObservationOp::Canonicalize,
            &canonicalize_observation(&canonical),
        );
        let canonical = canonical.map_err(|error| {
            format!(
                "declaration entry {} is unavailable: {error}",
                entry.relative_path.display()
            )
        })?;
        if !is_canonical_spelling(&path, &canonical) {
            refuse_external_discovery_reads();
        }
        if !canonical.starts_with(package_root) || !report_file_probe(&canonical, 1024 * 1024) {
            return Err(format!(
                "declaration entry {} escapes the installed package",
                entry.relative_path.display()
            ));
        }
    }
    Ok(entries)
}

fn collect_export_entries(
    package_name: &str,
    exports: &Value,
    root_already_selected: bool,
    entries: &mut Vec<DeclarationEntry>,
) -> Result<(), String> {
    match exports {
        Value::String(path) if !root_already_selected && is_declaration_path(path) => {
            entries.push(DeclarationEntry {
                module: package_name.to_owned(),
                relative_path: declaration_path(path)?,
                route: "exports:.".to_owned(),
            });
        }
        Value::Object(object) if object.keys().any(|key| key.starts_with('.')) => {
            for (subpath, value) in object {
                if subpath.contains('*') {
                    return Err(format!("wildcard export {subpath} is not exact"));
                }
                if subpath != "." && !subpath.starts_with("./") {
                    return Err(format!("export key {subpath} is not a package subpath"));
                }
                if subpath == "." && root_already_selected {
                    continue;
                }
                if let Some(path) = explicit_types_export(value)? {
                    let module = if subpath == "." {
                        package_name.to_owned()
                    } else {
                        format!("{package_name}/{}", &subpath[2..])
                    };
                    entries.push(DeclarationEntry {
                        module,
                        relative_path: declaration_path(path)?,
                        route: format!("exports:{subpath}"),
                    });
                }
            }
        }
        Value::Object(_) if !root_already_selected => {
            if let Some(path) = explicit_types_export(exports)? {
                entries.push(DeclarationEntry {
                    module: package_name.to_owned(),
                    relative_path: declaration_path(path)?,
                    route: "exports:.".to_owned(),
                });
            }
        }
        Value::Null | Value::String(_) | Value::Object(_) => {}
        _ => return Err("exports declaration routing is not statically supported".to_owned()),
    }
    Ok(())
}

fn explicit_types_export(value: &Value) -> Result<Option<&str>, String> {
    match value {
        Value::String(path) => Ok(is_declaration_path(path).then_some(path.as_str())),
        Value::Object(object) => match object.get("types") {
            Some(Value::String(path)) if is_declaration_path(path) => Ok(Some(path)),
            Some(Value::String(_)) => {
                Err("exports types target is not a declaration file".to_owned())
            }
            Some(_) => Err("exports types condition is ambiguous".to_owned()),
            None => Ok(None),
        },
        Value::Null => Ok(None),
        _ => Err("exports target is not statically supported".to_owned()),
    }
}

fn declaration_path(value: &str) -> Result<PathBuf, String> {
    if !is_declaration_path(value) {
        return Err(format!(
            "declaration target is not a .d.ts, .d.mts, or .d.cts file: {value}"
        ));
    }
    let path = Path::new(value.strip_prefix("./").unwrap_or(value));
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(format!(
            "declaration target is not package-relative: {value}"
        ));
    }
    Ok(path.to_path_buf())
}

fn is_declaration_path(value: &str) -> bool {
    crate::analyzer::js_ts::is_typescript_declaration_path(Path::new(value))
}

fn declaration_import_name(package_name: &str) -> String {
    let Some(suffix) = package_name.strip_prefix("@types/") else {
        return package_name.to_owned();
    };
    match suffix.split_once("__") {
        Some((scope, package)) => format!("@{scope}/{package}"),
        None => suffix.to_owned(),
    }
}

fn lockfile_candidates(config: &JsTsDependencyDiscoveryConfig, root: &Path) -> Vec<PathBuf> {
    let mut paths: BTreeSet<_> = config
        .lockfile_paths
        .iter()
        .map(|path| resolve(root, path))
        .collect();
    if config.discover_workspace_lockfiles {
        paths.extend([
            root.join("package-lock.json"),
            root.join("npm-shrinkwrap.json"),
        ]);
    }
    paths.into_iter().collect()
}

/// Shared exact-table decoder for installed API preparation and files-only
/// locked evidence. Version 1's dependency tree is deliberately unsupported.
pub(crate) fn exact_npm_packages_table(
    lock: &Value,
) -> Result<&serde_json::Map<String, Value>, String> {
    if !matches!(
        lock.get("lockfileVersion").and_then(Value::as_u64),
        Some(2 | 3)
    ) {
        return Err("supported npm lockfileVersion values are 2 and 3".to_owned());
    }
    lock.get("packages")
        .and_then(Value::as_object)
        .ok_or_else(|| "npm lockfile has no exact packages table".to_owned())
}

fn approved_package_roots(
    config: &JsTsDependencyDiscoveryConfig,
    project: &dyn Project,
) -> Vec<PathBuf> {
    if host_external_root(project).is_none() {
        return Vec::new();
    }
    let candidates: Vec<_> = if config.node_modules_roots.is_empty() {
        resolve_host_external_path(project, Path::new("node_modules"))
            .into_iter()
            .collect()
    } else {
        config
            .node_modules_roots
            .iter()
            .filter_map(|path| {
                if project.host_external_context().is_some() {
                    let relative = if path.is_absolute() {
                        match path.strip_prefix(project.root()) {
                            Ok(relative) => relative,
                            Err(_) => return resolve_host_external_path(project, path),
                        }
                    } else {
                        path.as_path()
                    };
                    let resolved = resolve_host_external_path(project, relative)?.normalize();
                    return resolved
                        .starts_with(host_external_root(project)?)
                        .then_some(resolved);
                }
                resolve_host_external_path(project, path)
            })
            .collect()
    };
    candidates
        .into_iter()
        .filter_map(|path| {
            let canonical = path.canonicalize();
            report_path_observation(
                &path,
                PathObservationOp::Canonicalize,
                &canonicalize_observation(&canonical),
            );
            let canonical = canonical.ok()?;
            if !is_canonical_spelling(&path, &canonical) {
                refuse_external_discovery_reads();
            }
            Some(canonical)
        })
        .collect()
}

fn safe_lock_package_path(value: &str) -> Option<PathBuf> {
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || !path
            .components()
            .any(|component| component.as_os_str() == "node_modules")
    {
        return None;
    }
    Some(path.to_path_buf())
}

fn lock_path_contains_node_modules(value: &str) -> bool {
    Path::new(value)
        .components()
        .any(|component| component.as_os_str() == "node_modules")
}

fn read_json_bounded(path: &Path, max_bytes: u64) -> Result<Value, String> {
    let bytes = read_json_bytes_bounded(path, max_bytes)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("could not parse JSON metadata: {error}"))
}

fn read_json_bytes_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let metadata = path
        .metadata()
        .map_err(|error| format!("could not inspect JSON metadata: {:?}", error.kind()))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "JSON metadata exceeds configured limit {max_bytes}"
        ));
    }
    let file = File::open(path)
        .map_err(|error| format!("could not open JSON metadata: {:?}", error.kind()))?;
    let bytes = read_bounded_bytes(file, max_bytes).map_err(|error| match error {
        BoundedReadError::Io(error) => {
            format!("could not read JSON metadata: {:?}", error.kind())
        }
        BoundedReadError::LimitExceeded => {
            format!("JSON metadata exceeds configured limit {max_bytes}")
        }
    })?;
    report_external_discovery_read(ExternalDiscoveryRead::file(path, &bytes));
    Ok(bytes)
}

fn report_file_probe(path: &Path, max_bytes: u64) -> bool {
    if !path.is_file() {
        if !path.exists() {
            report_external_discovery_read(ExternalDiscoveryRead::AbsentFile {
                absolute_path: path.to_path_buf(),
            });
        } else {
            refuse_external_discovery_reads();
        }
        return false;
    }
    let bytes = File::open(path).and_then(|file| {
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    match bytes {
        Ok(bytes) if bytes.len() as u64 <= max_bytes => {
            report_external_discovery_read(ExternalDiscoveryRead::file(path, &bytes));
        }
        _ => refuse_external_discovery_reads(),
    }
    true
}

fn slash_path(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn cancelled(cancellation: Option<&CancellationToken>) -> bool {
    brokk_bifrost_core::cancellation::optional_is_cancelled(cancellation)
}

/// tree-sitter-typescript 0.23 reports the `in keyof readonly T[]` form used
/// by TypeScript's standard library mapped properties as an ERROR child of a
/// computed property name, although the surrounding declaration tree is
/// complete and structurally traversable. Keep malformed trees error-grade;
/// recover only this known grammar gap.
fn has_unrecoverable_typescript_errors(root: Node<'_>) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if (node.is_error() || node.is_missing())
            && !is_known_typescript_computed_property_error(node)
        {
            return true;
        }
        push_named_children_reversed(node, &mut stack);
    }
    false
}

fn is_known_typescript_computed_property_error(node: Node<'_>) -> bool {
    if !node.is_error()
        || node.named_child_count() != 1
        || !node
            .parent()
            .is_some_and(|parent| parent.kind() == "computed_property_name")
    {
        return false;
    }
    let Some(readonly_type) = node.named_child(0) else {
        return false;
    };
    readonly_type.kind() == "readonly_type"
        && readonly_type.named_child_count() == 1
        && readonly_type
            .named_child(0)
            .is_some_and(|child| child.kind() == "array_type")
}

fn cancelled_outcome() -> DependencyDiscoveryOutcome {
    DependencyDiscoveryOutcome::cancelled_with_message("npm dependency discovery was cancelled")
}

#[cfg(test)]
mod producer_tests {

    use crate::analyzer::js_ts::external::*;
    use brokk_bifrost_analysis::analyzer::dependency_support::capture_external_discovery_reads;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_core::path_normalization::NormalizePath;

    use compiler::compile_pack;

    use producer::read_exact_source_set;

    struct TreeProject {
        root: PathBuf,
        host: brokk_bifrost_core::analyzer::tree_identity::HostExternalContext,
        lock: String,
    }
    impl Project for TreeProject {
        fn root(&self) -> &Path {
            &self.root
        }
        fn host_external_context(
            &self,
        ) -> Option<&brokk_bifrost_core::analyzer::tree_identity::HostExternalContext> {
            Some(&self.host)
        }
        fn analyzer_languages(&self) -> BTreeSet<Language> {
            BTreeSet::new()
        }
        fn all_files(
            &self,
        ) -> std::io::Result<BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>> {
            Ok(BTreeSet::new())
        }
        fn analyzable_files(
            &self,
            _: Language,
        ) -> std::io::Result<BTreeSet<brokk_bifrost_core::analyzer::ProjectFile>> {
            self.all_files()
        }
        fn file_by_rel_path(
            &self,
            rel: &Path,
        ) -> Option<brokk_bifrost_core::analyzer::ProjectFile> {
            (rel == Path::new("package-lock.json"))
                .then(|| brokk_bifrost_core::analyzer::ProjectFile::new(&self.root, rel))
        }
        fn lookup_literal(
            &self,
            rel: &Path,
        ) -> (
            Option<brokk_bifrost_core::analyzer::ProjectFile>,
            brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        ) {
            use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
            let file = self.file_by_rel_path(rel);
            let kind = if file.is_some() {
                WorkspacePathKind::File
            } else {
                WorkspacePathKind::Absent
            };
            (file, kind)
        }
        fn read_source_limited(
            &self,
            _: &brokk_bifrost_core::analyzer::ProjectFile,
            max: usize,
        ) -> std::io::Result<Option<String>> {
            Ok((self.lock.len() <= max).then(|| self.lock.clone()))
        }
        fn read_file_snapshot(
            &self,
            _: &brokk_bifrost_core::analyzer::ProjectFile,
        ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ProjectFileSnapshot> {
            Ok(
                brokk_bifrost_core::analyzer::project::ProjectFileSnapshot::disk(
                    self.lock.as_bytes().to_vec(),
                ),
            )
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#20912: npm omission scope and linked special inputs")]
    fn npm_omissions_respect_directory_scope_and_certified_links() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, WorkspaceFileOmission, WorkspaceFileOmissionReason as R,
        };
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let make =
            |path: &str, reason: R, target: Option<&str>, certified: bool| WorkspaceFileOmission {
                path: PathBuf::from(path),
                reason,
                link_target: target.map(PathBuf::from),
                bounded: None,
                directory_entries: certified.then(|| Arc::from([PathBuf::from("README.md")])),
            };
        for (rows, expected) in [
            (
                vec![make("node_modules/ext", R::SymlinkToDirectory, None, false)],
                false,
            ),
            (
                vec![
                    make(
                        "app",
                        R::SymlinkToDirectory,
                        Some("node_modules/vendor"),
                        true,
                    ),
                    make(
                        "node_modules/vendor/package-lock.json",
                        R::DanglingSymlink,
                        None,
                        false,
                    ),
                ],
                true,
            ),
        ] {
            let project = FileSetProject::from_listing(dir.path(), Vec::<PathBuf>::new(), rows);
            let limits = DependencyPackLimits::default();
            let mut diagnostics = BoundedDependencyDiagnostics::new(&limits);
            let (_, cancelled, _) = npm_lock_activation_rows(
                &project,
                &[],
                &limits,
                None,
                &mut diagnostics,
                &[],
                limits.producer.max_artifact_bytes,
            );
            assert!(!cancelled);
            assert_eq!(
                diagnostics
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "npm.files.omitted"),
                expected
            );
        }
    }

    #[test]
    fn tree_lockfile_uses_project_and_installed_packages_use_host_root() {
        let temp = tempfile::tempdir().unwrap();
        let synthetic = temp.path().join("synthetic");
        let host = temp.path().join("host");
        let package = host.join("node_modules/widget");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"widget","version":"2.1.0","types":"index.d.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            package.join("index.d.ts"),
            "export declare const widget: string;",
        )
        .unwrap();
        std::fs::create_dir_all(&synthetic).unwrap();
        std::fs::write(synthetic.join("package-lock.json"), "not the tree lockfile").unwrap();
        let mut project = TreeProject {
            root: synthetic,
            host: Default::default(),
            lock: r#"{"lockfileVersion":3,"packages":{"node_modules/widget":{"version":"2.1.0"}}}"#
                .to_owned(),
        };
        let config = JsTsDependencyDiscoveryConfig::default();
        let (hostless, reads) = capture_external_discovery_reads(|| {
            resolve_js_ts_semantic_pack_dependencies(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(!reads.complete);
        assert!(
            hostless
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "npm.external.unavailable")
        );
        assert!(
            !hostless
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "npm.lockfile.invalid")
        );
        project.host.host_root = Some(host);
        let (hosted, _) = capture_external_discovery_reads(|| {
            resolve_js_ts_semantic_pack_dependencies(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(!hosted.dependencies.is_empty(), "{:?}", hosted.diagnostics);
        assert!(
            !hosted
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "npm.lockfile.invalid")
        );
    }

    #[test]
    #[hardwon("#13580: a Windows canonical spelling difference refused npm external-read carry")]
    fn npm_package_roots_accept_windows_canonical_spelling() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        std::fs::write(
            root.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"node_modules/widget":{"version":"2.1.0"}}}"#,
        )
        .unwrap();
        let package = root.join("node_modules/widget");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"widget","version":"2.1.0","types":"index.d.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            package.join("index.d.ts"),
            "export declare function create(value: string): string;\n",
        )
        .unwrap();
        let project = brokk_bifrost_core::analyzer::project::FilesystemProject::new(root).unwrap();
        let config = JsTsDependencyDiscoveryConfig::default();
        let (outcome, reads) = capture_external_discovery_reads(|| {
            resolve_js_ts_semantic_pack_dependencies(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
            )
        });
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert!(
            reads.complete,
            "a benign node_modules spelling must not refuse external-read carry"
        );
    }

    #[test]
    #[hardwon("#19791: configured extensionless npm locks bypassed ambiguity")]
    fn configured_custom_npm_lock_counts_installed_versions() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"foo":"1.0.0"}},"node_modules/foo":{"version":"1.0.0","resolved":"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"}}}"#).unwrap();
        let vendor = format!(
            "{}{}",
            " ".repeat(4 * 1024 * 1024 + 1),
            r#"{"lockfileVersion":3,"packages":{"node_modules/foo":{"version":"2.0.0","resolved":"https://registry.npmjs.org/foo/-/foo-2.0.0.tgz"}}}"#
        );
        std::fs::write(root.join("vendor-lock"), vendor).unwrap();
        let package = root.join("node_modules/foo");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"foo","version":"2.0.0","types":"index.d.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            package.join("index.d.ts"),
            "export declare const foo: string;\n",
        )
        .unwrap();
        let project = TestProject::new(root, Language::TypeScript);
        let config = JsTsDependencyDiscoveryConfig {
            lockfile_paths: vec!["vendor-lock".into()],
            ..Default::default()
        };
        let outcome = resolve_js_ts_semantic_pack_dependencies(
            &config,
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        let rows = outcome
            .dependencies
            .iter()
            .filter(|row| {
                row.evidence
                    .package
                    .as_ref()
                    .is_some_and(|p| p.name == "foo")
            })
            .collect::<Vec<_>>();
        assert!(
            !rows.is_empty(),
            "production path must yield foo rows: {:?}",
            outcome.diagnostics
        );
        for row in rows {
            assert_eq!(
                row.evidence.authored_block,
                Some(AuthoredActivationBlock::AmbiguousLockedVersions {
                    versions: vec!["1.0.0".into(), "2.0.0".into()]
                })
            );
        }
    }

    #[test]
    #[hardwon("#19791: large indexed npm locks bypassed ambiguity")]
    fn large_indexed_npm_lock_blocks_split() {
        use brokk_bifrost_semantic_model::analyzer::semantic_model::runtime::AuthoredActivationBlock;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"app","version":"1.0.0","dependencies":{"foo":"1.0.0"}}"#,
        )
        .unwrap();
        let lock = format!(
            "{}{}",
            " ".repeat(4 * 1024 * 1024 + 1),
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0","dependencies":{"foo":"1.0.0"}},"node_modules/foo":{"version":"1.0.0"},"node_modules/other/node_modules/foo":{"version":"2.0.0"}}}"#
        );
        std::fs::write(root.join("package-lock.json"), lock).unwrap();
        let package = root.join("node_modules/foo");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"foo","version":"1.0.0","types":"index.d.ts"}"#,
        )
        .unwrap();
        std::fs::write(
            package.join("index.d.ts"),
            "export declare const foo: string;\n",
        )
        .unwrap();
        let project = TestProject::new(root, Language::TypeScript);
        let outcome = resolve_js_ts_semantic_pack_dependencies(
            &JsTsDependencyDiscoveryConfig::default(),
            &project,
            &DependencyPackLimits::default(),
            None,
        );
        let rows = outcome
            .dependencies
            .iter()
            .filter(|r| r.evidence.package.as_ref().is_some_and(|p| p.name == "foo"))
            .collect::<Vec<_>>();
        assert!(!rows.is_empty(), "{:?}", outcome.diagnostics);
        for row in rows {
            assert_eq!(
                row.evidence.authored_block,
                Some(AuthoredActivationBlock::AmbiguousLockedVersions {
                    versions: vec!["1.0.0".into(), "2.0.0".into()]
                })
            );
        }
    }

    #[test]
    fn npm_lock_change_or_optional_lock_appearance_invalidates_reads() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let lock = root.join("package-lock.json");
        std::fs::write(&lock, r#"{"lockfileVersion":3,"packages":{}}"#).unwrap();
        let project = TestProject::new(root, Language::TypeScript);
        let config = JsTsDependencyDiscoveryConfig::default();
        let discover = || {
            resolve_js_ts_semantic_pack_dependencies(
                &config,
                &project,
                &DependencyPackLimits::default(),
                None,
            )
        };
        let (outcome, reads) = capture_external_discovery_reads(discover);
        assert!(outcome.complete, "{:?}", outcome.diagnostics);
        assert!(reads.complete);
        // Approved node_modules root Canonicalize, deduplicated package-lock.json
        // receipt (probe + read), and absent npm-shrinkwrap.json probe.
        assert_eq!(reads.keys.len(), 3);
        assert!(reads.keys.iter().all(|key| key.still_matches()));
        std::fs::write(
            root.join("npm-shrinkwrap.json"),
            r#"{"lockfileVersion":3,"packages":{}}"#,
        )
        .unwrap();
        assert!(reads.keys.iter().any(|key| !key.still_matches()));
        std::fs::remove_file(root.join("npm-shrinkwrap.json")).unwrap();
        std::fs::write(&lock, r#"{"lockfileVersion":3,"packages":{"":{}}}"#).unwrap();
        assert!(reads.keys.iter().any(|key| !key.still_matches()));

        let package = root.join("node_modules/typescript");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"typescript","version":"7.0.2"}"#,
        )
        .unwrap();
        std::fs::write(
            &lock,
            r#"{"lockfileVersion":3,"packages":{"node_modules/typescript":{"version":"7.0.2"}}}"#,
        )
        .unwrap();
        let (_, reads) = capture_external_discovery_reads(discover);
        assert!(
            !reads.complete,
            "TypeScript config selection needs its own read recorder"
        );
    }

    const DECLARATIONS: &str = r#"
export interface Widget<T> extends Base<T> {
  value: T;
  transform(input: T): Promise<T>;
}

export declare class Builder {
  constructor(name: string);
  build(): Widget<string>;
}
export declare namespace Builder {
  function from(value: string): Builder;
}

export declare function create<T>(value: T): Widget<T>;
export declare function create(value: string): Widget<string>;
export type Choice = string | number;
export declare const version: string;
export declare namespace Tools {
  function parse(value: string): Widget<string>;
  interface Widget { nested: true }
}

interface LocalOnly { local: true }
export { LocalOnly as PublicLocal };

export interface Merged { left: string }
export interface Merged { right: number }

declare global {
  interface Window {
    widget: Widget<string>;
  }
}

interface Hidden {}
declare class AmbientHidden {}
declare namespace HiddenSpace { interface Widget { hidden: true } }
"#;

    #[test]
    fn declaration_producer_is_deterministic_and_structural() {
        let first_root = tempfile::tempdir().expect("first temp root");
        let second_root = tempfile::tempdir().expect("second temp root");
        let first = first_root.path().join("index.d.ts");
        let second = second_root.path().join("renamed.d.ts");
        std::fs::write(&first, DECLARATIONS).expect("write first declaration");
        std::fs::write(&second, DECLARATIONS).expect("write second declaration");

        let first_production = TypeScriptDeclarationPackProducer
            .produce_exact_artifact(&request(first), &ArtifactProducerLimits::default());
        let second_production = TypeScriptDeclarationPackProducer
            .produce_exact_artifact(&request(second), &ArtifactProducerLimits::default());

        assert_eq!(first_production.completeness, Completeness::Complete);
        assert!(first_production.diagnostics.is_empty());
        assert_eq!(first_production.pack, second_production.pack);
        let pack = first_production.pack.expect("declaration pack");
        let AuthoredPayload::DeclarationFacts { types, members, .. } = &pack.shards[0].payload
        else {
            panic!("declaration payload expected");
        };
        let type_names = types
            .iter()
            .map(|fact| fact.name.as_str())
            .collect::<Vec<_>>();
        assert!(type_names.contains(&"widget.Widget"));
        assert!(type_names.contains(&"widget.Builder"));
        assert!(type_names.contains(&"widget.Choice"));
        assert!(type_names.contains(&"widget.Window"), "{type_names:?}");
        assert!(type_names.contains(&"widget.Tools.Widget"));
        assert!(type_names.contains(&"widget.Merged"));
        assert!(!type_names.iter().any(|name| name.ends_with("Hidden")));
        assert!(!type_names.iter().any(|name| name.contains("HiddenSpace")));
        let local = types
            .iter()
            .find(|fact| fact.name == "widget.LocalOnly")
            .expect("locally declared re-export");
        assert!(local.aliases.contains(&"PublicLocal".to_owned()));
        assert!(local.aliases.contains(&"widget.PublicLocal".to_owned()));
        assert_eq!(
            members
                .iter()
                .filter(|member| member.name == "create")
                .count(),
            2
        );
        assert!(members.iter().any(|member| {
            member.name == "create"
                && member.signature.as_ref().is_some_and(|signature| {
                    signature.type_parameters == ["T"]
                        && signature.parameters[0].r#type == named_type("T".to_owned())
                })
        }));
        assert!(members.iter().any(|member| {
            member.name == "transform" && member.member_kind == MemberKind::Method
        }));
        assert!(members.iter().any(|member| {
            member.name == "constructor" && member.member_kind == MemberKind::Constructor
        }));
        let builder = types
            .iter()
            .find(|fact| fact.name == "widget.Builder")
            .expect("merged class and namespace");
        assert!(members.iter().any(|member| {
            member.owner == builder.id
                && member.name == "from"
                && member.member_kind == MemberKind::Function
        }));
        let merged = types
            .iter()
            .find(|fact| fact.name == "widget.Merged")
            .expect("merged interface");
        let merged_member_names = members
            .iter()
            .filter(|member| member.owner == merged.id)
            .map(|member| member.name.as_str())
            .collect::<Vec<_>>();
        assert!(merged_member_names.contains(&"left"));
        assert!(merged_member_names.contains(&"right"));
    }

    #[test]
    fn declaration_producer_rejects_unexported_surface() {
        let root = tempfile::tempdir().expect("temp root");
        let path = root.path().join("index.d.ts");
        std::fs::write(&path, "export {};\ninterface Hidden { value: string }\n")
            .expect("write declaration");

        let production = TypeScriptDeclarationPackProducer
            .produce_exact_artifact(&request(path), &ArtifactProducerLimits::default());

        assert_eq!(production.completeness, Completeness::Partial);
        assert!(production.pack.is_none());
        assert_eq!(
            production.diagnostics[0].code,
            "typescript.declaration.no_external_declarations"
        );
    }

    #[test]
    fn typescript_error_recovery_is_limited_to_computed_property_names() {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
            .expect("tree-sitter TypeScript language must load");
        let library_declaration = "interface Symbol { readonly [Symbol.unscopables]: { [K in keyof readonly any[]]?: boolean; }; }";
        let library_tree = parser
            .parse(library_declaration, None)
            .expect("parse standard-library declaration");
        assert!(library_tree.root_node().has_error());
        assert!(!has_unrecoverable_typescript_errors(
            library_tree.root_node()
        ));

        let malformed_tree = parser
            .parse("interface {", None)
            .expect("parse malformed declaration");
        assert!(malformed_tree.root_node().has_error());
        assert!(has_unrecoverable_typescript_errors(
            malformed_tree.root_node()
        ));
    }

    fn declaration_production(source: &str, limits: &ArtifactProducerLimits) -> ArtifactProduction {
        let root = tempfile::tempdir().expect("temp root");
        let path = root.path().join("index.d.ts");
        std::fs::write(&path, source).expect("write declaration");
        TypeScriptDeclarationPackProducer.produce_exact_artifact(&request(path), limits)
    }

    /// Produce a pack for `widget` and require the compiler to accept it,
    /// as pack installation does.
    fn compiled_declarations(source: &str) -> (Completeness, Vec<TypeFact>, Vec<MemberFact>) {
        let production = declaration_production(source, &ArtifactProducerLimits::default());
        let pack = production.pack.unwrap_or_else(|| {
            panic!("no pack: {:?}", production.diagnostics);
        });
        if let Err(errors) = compile_pack(&pack, &Default::default()) {
            panic!("pack does not compile: {errors:?}");
        }
        let AuthoredPayload::DeclarationFacts { types, members, .. } =
            pack.shards.into_iter().next().expect("one shard").payload
        else {
            panic!("declaration payload expected");
        };
        (production.completeness, types, members)
    }

    fn assert_default_export(source: &str) {
        let (completeness, _, members) = compiled_declarations(source);
        assert_eq!(completeness, Completeness::Complete);
        let value = members
            .iter()
            .find(|member| member.name == "create")
            .expect("local callable");
        assert!(
            value.aliases.contains(&"widget.default".to_owned()),
            "{members:?}"
        );
        assert!(value.aliases.contains(&"default".to_owned()));
        assert_eq!(signature_of(&members, "create").parameters.len(), 1);
    }

    use brokk_bifrost_test_macros::hardwon;
    #[test]
    fn library_source_set_emits_global_shards_and_requires_reference_closure() {
        let root = tempfile::tempdir().expect("library source root");
        std::fs::create_dir_all(root.path().join("lib")).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"typescript","version":"7.0.2","license":"Apache-2.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.es5.d.ts"),
            "/// <reference lib=\"dom\" />\ninterface Array<T> { length: number }\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.dom.d.ts"),
            "interface Array<T> { length: number }\ninterface Document { title: string }\n",
        )
        .unwrap();
        let artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("package.json"),
                PathBuf::from("lib/lib.dom.d.ts"),
                PathBuf::from("lib/lib.es5.d.ts"),
            ],
            32,
            16,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(PathBuf::new());
        request.artifact_kind = ExternalArtifactKind::TypeScriptLibrarySet;
        request.activation.clear();
        let production = TypeScriptDeclarationPackProducer.produce_loaded_library_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
            "package.json",
            &[
                ("es5".to_owned(), "lib/lib.es5.d.ts".to_owned()),
                ("dom".to_owned(), "lib/lib.dom.d.ts".to_owned()),
            ],
        );
        assert_eq!(
            production.completeness,
            Completeness::Complete,
            "{:#?}",
            production.diagnostics
        );
        let pack = production.pack.expect("built-in library pack");
        compile_pack(&pack, &Default::default()).expect("multi-library augmentation pack");
        assert_eq!(
            pack.carried_sources,
            ["lib/lib.dom.d.ts", "lib/lib.es5.d.ts"]
        );
        assert_eq!(pack.shards.len(), 2);
        let es5 = pack
            .shards
            .iter()
            .find(|shard| shard.id.ends_with(".es5"))
            .expect("es5 shard");
        let AuthoredPayload::DeclarationFacts { types, .. } = &es5.payload else {
            panic!("declaration facts expected");
        };
        assert!(!types.iter().any(|fact| fact.name == "global.Array"));
        assert!(pack.shards.iter().any(|shard| {
            matches!(&shard.payload, AuthoredPayload::DeclarationFacts { types, .. }
                if types.iter().any(|fact| fact.name == "Array"))
        }));
        assert_eq!(es5.activation[0].configurations, ["typescript-lib:es5"]);
        assert_eq!(
            es5.activation[0]
                .package
                .as_ref()
                .unwrap()
                .version
                .as_deref(),
            Some("=7.0.2")
        );
    }

    #[test]
    fn library_source_set_rejects_missing_triple_slash_reference() {
        let production = produce_library_source_set(
            "/// <reference lib=\"dom\" />\ninterface Array<T> { length: number }\n",
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "typescript.library.reference_missing")
        );
    }

    #[test]
    fn library_source_set_diagnoses_unknown_triple_slash_reference() {
        let production = produce_library_source_set(
            "/// <reference lib = \"not-a-real-lib\" />\ninterface Array<T> {}\n",
        );
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "typescript.library.reference_unknown")
        );
    }

    fn produce_library_source_set(es5_declaration: &str) -> ArtifactProduction {
        let root = tempfile::tempdir().expect("library source root");
        std::fs::create_dir_all(root.path().join("lib")).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"typescript","version":"7.0.2","license":"Apache-2.0"}"#,
        )
        .unwrap();
        std::fs::write(root.path().join("lib/lib.es5.d.ts"), es5_declaration).unwrap();
        let artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("package.json"),
                PathBuf::from("lib/lib.es5.d.ts"),
            ],
            32,
            16,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(PathBuf::new());
        request.artifact_kind = ExternalArtifactKind::TypeScriptLibrarySet;
        TypeScriptDeclarationPackProducer.produce_loaded_library_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
            "package.json",
            &[("es5".to_owned(), "lib/lib.es5.d.ts".to_owned())],
        )
    }

    #[test]
    fn aggregate_library_shard_selectors_include_transitive_components() {
        let root = tempfile::tempdir().expect("library source root");
        std::fs::create_dir_all(root.path().join("lib")).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"typescript","version":"7.0.2","license":"Apache-2.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.es5.d.ts"),
            "interface Array<T> { length: number }\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.es2015.core.d.ts"),
            "/// <reference lib = \"es5\" />\ninterface PromiseLike<T> {}\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.es2015.d.ts"),
            "/// <reference lib=\"es5\" />\n/// <reference lib=\"es2015.core\" />\n",
        )
        .unwrap();
        let libraries = [
            ("es5".to_owned(), "lib/lib.es5.d.ts".to_owned()),
            (
                "es2015.core".to_owned(),
                "lib/lib.es2015.core.d.ts".to_owned(),
            ),
            ("es2015".to_owned(), "lib/lib.es2015.d.ts".to_owned()),
        ];
        let artifact = read_exact_source_set(
            root.path(),
            &libraries
                .iter()
                .map(|(_, path)| PathBuf::from(path))
                .chain([PathBuf::from("package.json")])
                .collect::<Vec<_>>(),
            32,
            16,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(PathBuf::new());
        request.artifact_kind = ExternalArtifactKind::TypeScriptLibrarySet;
        request.activation = vec![ActivationSelector {
            production_input_digest: None,
            package: None,
            module: None,
            toolchain: None,
            targets: Vec::new(),
            configurations: vec!["typescript-lib:es2015".to_owned()],
            artifact_sha256: None,
        }];
        let production = TypeScriptDeclarationPackProducer.produce_loaded_library_set(
            &request,
            &ArtifactProducerLimits::default(),
            None,
            &artifact,
            "package.json",
            &libraries,
        );
        assert_eq!(production.completeness, Completeness::Complete);
        let pack = production.pack.unwrap();
        let es5 = pack
            .shards
            .iter()
            .find(|shard| shard.id.ends_with(".es5"))
            .unwrap();
        assert!(
            es5.activation[0]
                .configurations
                .contains(&"typescript-lib:es2015".to_owned())
        );
    }

    #[test]
    fn library_source_set_uses_one_record_budget() {
        let root = tempfile::tempdir().expect("library source root");
        std::fs::create_dir_all(root.path().join("lib")).unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r#"{"name":"typescript","version":"7.0.2","license":"Apache-2.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.es5.d.ts"),
            "interface Array<T> { length: number }\ninterface Object {}\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("lib/lib.dom.d.ts"),
            "interface Document { title: string }\n",
        )
        .unwrap();
        let artifact = read_exact_source_set(
            root.path(),
            &[
                PathBuf::from("package.json"),
                PathBuf::from("lib/lib.dom.d.ts"),
                PathBuf::from("lib/lib.es5.d.ts"),
            ],
            32,
            16,
            &ArtifactProducerLimits::default(),
        )
        .unwrap();
        let mut request = request(PathBuf::new());
        request.artifact_kind = ExternalArtifactKind::TypeScriptLibrarySet;
        let limits = ArtifactProducerLimits {
            max_records: 2,
            ..ArtifactProducerLimits::default()
        };
        let production = TypeScriptDeclarationPackProducer.produce_loaded_library_set(
            &request,
            &limits,
            None,
            &artifact,
            "package.json",
            &[
                ("es5".to_owned(), "lib/lib.es5.d.ts".to_owned()),
                ("dom".to_owned(), "lib/lib.dom.d.ts".to_owned()),
            ],
        );
        assert_eq!(production.completeness, Completeness::Partial);
        assert!(
            production
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "limit.records")
        );
    }

    #[test]
    fn library_activation_evidence_is_exact_and_narrow() {
        let root_dir = tempfile::tempdir().unwrap();
        // FilesystemProject stores the canonical root (macOS /private/var, Windows long
        // names instead of an 8.3 TEMP spelling); the config path must use it.
        let root = root_dir.path().canonicalize().unwrap().normalize();
        let config = root.as_path().join("tsconfig.json");
        std::fs::write(&config, r#"{"compilerOptions":{"lib":["ES5","DOM"]}}"#).unwrap();
        let outcome = typescript_library_activation_evidence(&config, root.as_path());
        assert!(outcome.selection.is_complete(), "{outcome:?}");
        assert_eq!(outcome.selection.libraries(), ["dom", "es5"]);
        assert!(outcome.evidence.len() > 2);
        assert!(outcome.evidence.iter().all(|evidence| {
            evidence.package.as_ref().is_some_and(|package| {
                package.name == TYPESCRIPT_STDLIB_PACKAGE
                    && package.version.as_ref().is_some_and(|version| {
                        version == &Version::parse(TYPESCRIPT_STDLIB_VERSION).unwrap()
                    })
            })
        }));
        assert!(
            outcome
                .evidence
                .iter()
                .any(|evidence| evidence.configuration.as_deref() == Some("typescript-lib:dom"))
        );
        assert!(
            outcome
                .evidence
                .iter()
                .any(|evidence| evidence.configuration.as_deref() == Some("typescript-lib:es2015"))
        );
    }

    #[test]
    fn malformed_library_config_has_no_uncertain_activation() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("tsconfig.json");
        std::fs::write(
            &config,
            r#"{"compilerOptions":{"lib":["DOM","not-a-library"]}}"#,
        )
        .unwrap();
        let outcome = typescript_library_activation_evidence(&config, root.path());
        assert!(!outcome.selection.is_complete());
        assert!(outcome.selection.libraries().is_empty());
        assert!(outcome.evidence.is_empty());
        assert!(!outcome.diagnostics.is_empty());
    }

    #[test]
    #[hardwon("#3765: Regression for top-level `export default` losing its declaration surface")]
    fn default_value_export_at_top_level() {
        assert_default_export(
            "declare function create(input: string): string; export default create;",
        );
    }

    #[test]
    #[hardwon("#3765: Regression for default value exports inside a self-named ambient module")]
    fn default_value_export_in_self_named_module() {
        assert_default_export(
            "declare module 'widget' { function create(input: string): string; export default create; }",
        );
    }

    fn assert_export_import_partial(source: &str) {
        let (completeness, _, members) = compiled_declarations(source);
        assert_eq!(completeness, Completeness::Partial, "{members:?}");
        assert!(members.iter().any(|member| member.name == "version"));
    }

    #[test]
    #[hardwon("#3765: Pins unsupported top-level export-import completeness behavior")]
    fn export_import_at_top_level_is_partial() {
        assert_export_import_partial(
            "export declare const version: string; export import api = require('api');",
        );
    }

    #[test]
    #[hardwon("#3765: Pins unsupported export-import completeness inside an ambient module")]
    fn export_import_in_self_named_module_is_partial() {
        assert_export_import_partial(
            "declare module 'widget' { export const version: string; export import api = require('api'); }",
        );
    }

    #[test]
    #[hardwon(
        "#3765: Checks named function/class/interface defaults preserve aliases, signatures, and module-wrapped forms"
    )]
    fn named_default_exports_preserve_declarations_and_signatures() {
        for wrapped in [false, true] {
            for body in [
                "export default function create(input: string): string;",
                "declare const create: (input: string) => string; export default create;",
                "export default class Builder { build(input: string): string; }",
                "export default interface Builder { build(input: string): string; }",
            ] {
                let source = if wrapped {
                    format!("declare module 'widget' {{ {body} }}")
                } else {
                    body.to_owned()
                };
                let (completeness, types, members) = compiled_declarations(&source);
                assert_eq!(completeness, Completeness::Complete, "{source}");
                if body.contains("Builder") {
                    let builder = types
                        .iter()
                        .find(|fact| fact.name == "widget.Builder")
                        .unwrap();
                    assert!(
                        builder.aliases.contains(&"widget.default".to_owned()),
                        "{source}"
                    );
                    assert!(
                        members
                            .iter()
                            .any(|member| member.owner == builder.id && member.name == "build")
                    );
                    assert_eq!(signature_of(&members, "build").parameters.len(), 1);
                } else {
                    let create = members
                        .iter()
                        .find(|member| member.name == "create")
                        .unwrap();
                    assert!(
                        create.aliases.contains(&"widget.default".to_owned()),
                        "{source}"
                    );
                    assert!(create.signature.is_some());
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#3765: Exercises warning caps, unresolved/default and export-import boundaries, and compilable partial packs"
    )]
    fn unsupported_exports_have_bounded_warnings_and_partial_packs() {
        for (body, code) in [
            (
                "export default class { run(): void; }",
                "typescript.default_export.unsupported",
            ),
            (
                "import create from 'other'; export default create;",
                "typescript.default_export.unresolved",
            ),
            (
                "import * as other from 'other'; export default other.create;",
                "typescript.default_export.unsupported",
            ),
            (
                "export import api = require('api');",
                "typescript.export_import.unsupported",
            ),
            (
                "import other = require('other'); export import api = other.Api;",
                "typescript.export_import.unsupported",
            ),
        ] {
            for wrapped in [false, true] {
                let body = format!("export const version: string; {body}");
                let source = if wrapped {
                    format!("declare module 'widget' {{ {body} }}")
                } else {
                    body
                };
                for max_diagnostics in [0, 1] {
                    let production = declaration_production(
                        &source,
                        &ArtifactProducerLimits {
                            max_diagnostics,
                            ..ArtifactProducerLimits::default()
                        },
                    );
                    assert_eq!(production.completeness, Completeness::Partial, "{source}");
                    assert_eq!(production.diagnostics.len(), max_diagnostics, "{source}");
                    if max_diagnostics == 0 {
                        assert_eq!(production.suppressed_diagnostics.warnings, 1, "{source}");
                    } else {
                        let diagnostic = &production.diagnostics[0];
                        assert_eq!(diagnostic.code, code, "{source}");
                        assert_eq!(diagnostic.severity, ProducerDiagnosticSeverity::Warning);
                        assert!(diagnostic.location.is_some());
                    }
                    let pack = production.pack.expect("retained version declaration");
                    assert_eq!(pack.completeness, Completeness::Partial);
                    compile_pack(&pack, &Default::default()).expect("partial pack compiles");
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#3762: Ensures private import aliases and unrelated ambient defaults do not degrade a valid declaration pack"
    )]
    fn private_import_alias_and_foreign_default_do_not_degrade_pack() {
        let (completeness, _, members) = compiled_declarations(
            "import api = require('api'); export const version: string; declare module 'foreign' { export default class {} }",
        );
        assert_eq!(completeness, Completeness::Complete);
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].name, "version");
        assert!(members[0].aliases.is_empty());
    }

    fn signature_of<'a>(members: &'a [MemberFact], name: &str) -> &'a Signature {
        members
            .iter()
            .find(|member| member.name == name)
            .and_then(|member| member.signature.as_ref())
            .unwrap_or_else(|| panic!("member {name} with a signature in {members:?}"))
    }

    fn parameter_names(parameters: &[Parameter]) -> Vec<Option<&str>> {
        parameters
            .iter()
            .map(|parameter| parameter.name.as_deref())
            .collect()
    }

    /// Each fixture is the failing shape from one npm package's published
    /// declaration entry (#3762).
    #[test]
    #[hardwon(
        "#3762: Uses failing npm declaration examples and checks destructured formal slots compile with stable names"
    )]
    fn destructured_parameters_produce_compilable_packs() {
        let fixtures = [
            (
                "@jridgewell/gen-mapping",
                "export declare class GenMapping {\n    constructor({ file, sourceRoot }?: Options);\n}\n",
            ),
            (
                "fdir",
                "export declare class Builder {\n  withSymlinks({\n    resolvePaths\n  }?: {\n    resolvePaths?: boolean | undefined;\n  }): this;\n}\n",
            ),
            (
                "@tailwindcss/node",
                "declare function optimize(input: string, { file, minify, map }?: OptimizeOptions): TransformResult;\nexport { optimize };\n",
            ),
            (
                "tailwind-merge",
                "declare const mergeConfigs: <T extends string>(baseConfig: AnyConfig, { cacheSize, prefix, }: ConfigExtension<T>) => AnyConfig;\nexport { mergeConfigs };\n",
            ),
        ];
        for (package, source) in fixtures {
            let (completeness, _, members) = compiled_declarations(source);
            assert_eq!(completeness, Completeness::Complete, "{package}");
            assert!(!members.is_empty(), "{package}");
        }

        let (_, _, members) = compiled_declarations(
            "export declare function spread(first: string, [left, right]: [number, number], { a, b }: Options, ...rest: string[]): void;\n\
             export declare function spreadPattern(...[head, tail]: string[]): void;\n\
             export declare const merge: (base: Config, { cacheSize }: Extension) => Config;\n",
        );
        let spread = signature_of(&members, "spread");
        assert_eq!(
            parameter_names(&spread.parameters),
            [Some("first"), None, None, Some("rest")]
        );
        assert!(spread.parameters[3].variadic);
        let spread_pattern = signature_of(&members, "spreadPattern");
        assert_eq!(parameter_names(&spread_pattern.parameters), [None]);
        assert!(spread_pattern.parameters[0].variadic);
        let Some(TypeRef::Function { parameters, .. }) = &signature_of(&members, "merge").returns
        else {
            panic!("function-typed constant");
        };
        assert_eq!(parameter_names(parameters), [Some("base"), None]);
    }

    /// `@oxc-project/types` declares `decorators?: [];` on AST node interfaces.
    #[test]
    #[hardwon(
        "#3762: Checks empty tuple types project as unknown without losing ordinary tuple structure"
    )]
    fn empty_tuple_type_produces_compilable_pack() {
        let (_, _, members) = compiled_declarations(
            "export interface IdentifierName {\n  decorators?: [];\n  annotated?: [/* none */];\n  pair: [string, number];\n}\n",
        );
        assert_eq!(
            signature_of(&members, "decorators").returns,
            Some(named_type("unknown".to_owned()))
        );
        assert_eq!(
            signature_of(&members, "annotated").returns,
            Some(named_type("unknown".to_owned()))
        );
        assert_eq!(
            signature_of(&members, "pair").returns,
            Some(TypeRef::Tuple {
                elements: vec![
                    named_type("string".to_owned()),
                    named_type("number".to_owned())
                ]
            })
        );
    }

    /// `locate-character` wraps its whole entry in `declare module
    /// 'locate-character' { ... }` with no export clause, so every declaration
    /// in the block is exported, including the ones without `export`.
    #[test]
    #[hardwon(
        "#3762: Checks implicit exports in self-named modules while excluding unrelated wildcard declarations"
    )]
    fn self_named_ambient_module_is_the_module_body() {
        let (completeness, types, members) = compiled_declarations(
            "declare module 'widget' {\n\
             \texport function getLocator(source: string, options?: Options | undefined): (search: string | number) => Location | undefined;\n\
             \texport type Location = Location_1;\n\
             \tinterface Options {\n\t\toffsetLine?: number;\n\t}\n\
             \tinterface Location_1 {\n\t\tline: number;\n\t}\n\
             }\n\
             declare module '*.svg' {\n\tconst content: string;\n\texport default content;\n}\n",
        );
        assert_eq!(completeness, Completeness::Complete);
        let root = types
            .iter()
            .find(|fact| fact.name == "widget")
            .expect("root module");
        assert_eq!(
            types
                .iter()
                .map(|fact| fact.name.as_str())
                .collect::<Vec<_>>(),
            [
                "widget",
                "widget.Location",
                "widget.Location_1",
                "widget.Options"
            ]
        );
        assert!(members.iter().any(|member| {
            member.name == "getLocator"
                && member.owner == root.id
                && member.member_kind == MemberKind::Function
        }));
        assert!(!members.iter().any(|member| member.name == "content"));
    }

    /// `devalue` wraps its entry the same way but ends the block with
    /// `export {};`, so only `export`-marked declarations and the export
    /// clause's names are exported.
    #[test]
    #[hardwon(
        "#3762: Checks explicit export clauses prevent hidden ambient declarations from entering the public surface"
    )]
    fn ambient_module_export_clause_limits_implicit_exports() {
        let (completeness, types, members) = compiled_declarations(
            "declare module 'widget' {\n\
             \texport type StringifyOptions = StringifyOptions_1;\n\
             \texport function uneval(value: any): string;\n\
             \ttype StringifyOptions_1 = { reducers?: object };\n\
             \tfunction hidden(): void;\n\
             \tinterface Renamed { value: string }\n\
             \texport { Renamed as Public };\n\
             }\n",
        );
        assert_eq!(completeness, Completeness::Complete);
        assert_eq!(
            types
                .iter()
                .map(|fact| fact.name.as_str())
                .collect::<Vec<_>>(),
            ["widget", "widget.Renamed", "widget.StringifyOptions"]
        );
        let renamed = types
            .iter()
            .find(|fact| fact.name == "widget.Renamed")
            .expect("clause-exported interface");
        assert!(renamed.aliases.contains(&"widget.Public".to_owned()));
        assert!(members.iter().any(|member| member.name == "uneval"));
        assert!(!members.iter().any(|member| member.name == "hidden"));
    }

    /// TypeScript merges a class and an interface of the same name into one
    /// class type. The interface's members and `extends` targets join the
    /// class, in either source order.
    #[test]
    #[hardwon(
        "#3765: An interface and a class with the same name were a declaration merge warning instead of one class"
    )]
    fn class_and_interface_merge_into_one_class_in_either_order() {
        let class_first = "declare module 'widget' {\n\
             \texport abstract class Spring<T> {\n\t\tconstructor(value: T);\n\t\tset(value: T): void;\n\t}\n\
             \texport interface Spring<T> extends Readable<T> {\n\t\tsubscribe(run: (value: T) => void): void;\n\t}\n\
             }\n";
        let interface_first = "declare module 'widget' {\n\
             \texport interface Spring<T> extends Readable<T> {\n\t\tsubscribe(run: (value: T) => void): void;\n\t}\n\
             \texport abstract class Spring<T> {\n\t\tconstructor(value: T);\n\t\tset(value: T): void;\n\t}\n\
             }\n";
        let mut merged = Vec::new();
        for source in [class_first, interface_first] {
            let (completeness, types, members) = compiled_declarations(source);
            assert_eq!(completeness, Completeness::Complete);
            let spring = types
                .iter()
                .filter(|fact| fact.name == "widget.Spring")
                .collect::<Vec<_>>();
            let [spring] = spring.as_slice() else {
                panic!("one merged type expected: {types:?}");
            };
            let mut member_names = members
                .iter()
                .filter(|member| member.owner == spring.id)
                .map(|member| member.name.clone())
                .collect::<Vec<_>>();
            member_names.sort_unstable();
            merged.push((
                spring.type_kind,
                spring.is_abstract,
                spring.type_parameters.clone(),
                spring.hierarchy.clone(),
                member_names,
            ));
        }
        assert_eq!(merged[0].0, TypeKind::Class);
        assert!(merged[0].1, "abstract class keeps its abstractness");
        assert_eq!(merged[0].2, ["T"]);
        assert_eq!(merged[0].3.len(), 1, "{:?}", merged[0].3);
        assert_eq!(merged[0].3[0].hierarchy_kind, HierarchyKind::Extends);
        assert_eq!(merged[0].4, ["constructor", "set", "subscribe"]);
        assert_eq!(merged[0], merged[1]);
    }

    fn request(path: PathBuf) -> ArtifactProductionRequest {
        ArtifactProductionRequest {
            path,
            artifact_kind: ExternalArtifactKind::TypeScriptDeclarationFile,
            pack_id: "bifrost.external.typescript".to_owned(),
            pack_version: "1.0.0".to_owned(),
            ecosystem: "npm".to_owned(),
            compatibility: Compatibility {
                bifrost: None,
                toolchains: Vec::new(),
            },
            activation: vec![ActivationSelector {
                production_input_digest: None,
                package: Some(NameSelector {
                    name: "widget".to_owned(),
                    version: Some("=1.2.3".to_owned()),
                }),
                module: Some(NameSelector {
                    name: "widget".to_owned(),
                    version: None,
                }),
                toolchain: None,
                targets: Vec::new(),
                configurations: Vec::new(),
                artifact_sha256: None,
            }],
            provenance: Provenance {
                rust_artifact_approximation: None,
                source: "test".to_owned(),
                revision: Some("1.2.3".to_owned()),
            },
            license: "NOASSERTION".to_owned(),
            safety: Safety {
                generated_code_only: false,
                review_required: false,
            },
        }
    }
}
