//! Composer project-scope topology. Unlike a compiler unit, composer.json
//! establishes a dependency root for PHP files in its directory, up to the
//! nearest nested project. This is project scope, not runtime execution proof.
//! Pinned views read configuration from their selected project facade. Each
//! manifest and lock path and its one captured buffer must match the selected
//! configuration's identity; a mismatch or unavailable selection fails closed.

use std::path::Path;

use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::languages::{BuildModelProvider, omission_hides_source};
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex;
use brokk_bifrost_analysis::analyzer::topology::{
    FileOwnership, FileOwnershipState, TargetKindTag, TopologyAxis, TopologyBuildSystem,
    TopologyCompleteness, TopologyDefiningLocation, TopologyEntity, TopologyEntityAttributes,
    TopologyEntityKind, TopologyProvenance, TopologyProvenanceKind, TopologySupport,
    WorkspaceTopology,
};
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::project::WorkspaceFileOmissionReason;
use brokk_bifrost_core::hash::{HashMap, HashSet};

use super::PhpAnalyzer;
use super::dependency_evidence::{
    ComposerLayout, composer_layout, composer_project, in_vendor, is_composer_project_input,
};

static SUPPORT: TopologySupport = TopologySupport::NONE
    .supported(TopologyAxis::BuildProjects)
    .supported(TopologyAxis::Targets)
    .supported(TopologyAxis::FileOwnership);

pub(crate) struct ComposerBuildModel;
pub(crate) static COMPOSER_BUILD_MODEL: ComposerBuildModel = ComposerBuildModel;

impl BuildModelProvider for ComposerBuildModel {
    fn provider(&self) -> brokk_bifrost_analysis::analyzer::topology::TopologyProvider {
        brokk_bifrost_analysis::analyzer::topology::TopologyProvider::Composer
    }
    fn support(&self) -> &'static TopologySupport {
        &SUPPORT
    }

    fn topology(&self, analyzer: &dyn IAnalyzer) -> Option<WorkspaceTopology> {
        let php = resolve_analyzer::<PhpAnalyzer>(analyzer)?;
        if brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request().is_none() {
            return Some(failed());
        }
        let selected = match php.inner.request_workspace_snapshots() {
            Ok(selected) => selected,
            Err(_) => return Some(failed()),
        };
        let pinned = php.inner.pins_source_against_live_disk();
        if (pinned && php.inner.pinned_project_view().is_none())
            || (!pinned && php.inner.selected_membership_needs_live_source())
            || selected.get("php").is_none()
            || selected.get("php") != php.inner.selected_workspace_snapshots().get("php")
        {
            return Some(failed());
        }
        // Record the same selection dependency as the dependency-evidence row.
        if php.dependency_file_evidence().is_err() {
            return Some(failed());
        }
        let project = php.inner.project();
        let (files, omissions, _) = match project.all_files_with_omissions() {
            Ok(listing) => listing,
            Err(_) => return Some(failed()),
        }
        .into_parts();
        let mut manifests: Vec<_> = files
            .iter()
            .filter(|file| {
                file.rel_path()
                    .file_name()
                    .is_some_and(|name| name == "composer.json")
                    && !in_vendor(file.rel_path())
            })
            .collect();
        manifests.sort_by(|left, right| left.rel_path().cmp(right.rel_path()));
        let Some(expected_inputs) = php.inner.selected_configuration_input_blobs() else {
            return Some(failed());
        };
        let expected: HashMap<_, _> = expected_inputs
            .into_iter()
            .filter(|(file, _)| is_composer_project_input(file.rel_path()))
            .map(|(file, oid)| (file.rel_path().to_path_buf(), oid))
            .collect();
        let mut inputs = HashMap::default();
        for file in files
            .iter()
            .filter(|file| is_composer_project_input(file.rel_path()))
        {
            let Some(expected_oid) = expected.get(file.rel_path()) else {
                return Some(failed());
            };
            // A failed read is decided after vendor filtering. A selected
            // buffer that was read must still match its selected identity.
            let source = project
                .read_source_snapshot_limited(file, 4 * 1024 * 1024)
                .ok()
                .flatten();
            if source
                .as_ref()
                .is_some_and(|source| source.oid() != *expected_oid)
            {
                return Some(failed());
            }
            inputs.insert(file.rel_path().to_path_buf(), source);
        }
        if inputs.len() != expected.len() {
            return Some(failed());
        }
        let ComposerLayout {
            projects,
            vendor_roots,
        } = match composer_layout(manifests.into_iter().map(|manifest| {
            let path = manifest.rel_path();
            (
                path,
                inputs
                    .get(path)
                    .expect("every listed manifest has a selected input")
                    .as_ref()
                    .map(|source| source.source()),
            )
        })) {
            Ok(layout) => layout,
            Err(_) => return Some(failed()),
        };
        // An omitted path inside an active vendor tree cannot hide a PHP or
        // Composer input eligible for ownership. A configured root itself is
        // not excluded: only paths strictly below it are known vendor entries.
        let excluded = |path: &Path| {
            in_vendor(path)
                || path
                    .ancestors()
                    .skip(1)
                    .any(|ancestor| vendor_roots.contains(ancestor))
        };
        // A lock read is relevant only when it may establish a lock-only
        // project boundary outside vendor; an active manifest already supplies
        // the boundary in its directory.
        if inputs.iter().any(|(path, source)| {
            source.is_none()
                && path.file_name().is_some_and(|name| name == "composer.lock")
                && !excluded(path)
                && path
                    .parent()
                    .is_some_and(|parent| !projects.contains(parent))
        }) {
            return Some(failed());
        }
        // Only omissions that can hide PHP sources (extensions come from the
        // language table, `["php"]`) matter; other languages' files do not.
        let inventory = php.inner.source_file_inventory_where(|omission| {
            !excluded(&omission.path) && omission_hides_source(Language::Php, omission)
        });
        if !inventory.complete {
            return Some(failed());
        }
        let php_files = inventory.rows;
        // Only a known file at a known, irrelevant path can otherwise be
        // ignored. Directories and unknown kinds may hide inputs below them.
        if omissions.iter().any(|omission| {
            !excluded(&omission.path)
                && (!matches!(
                    omission.reason,
                    WorkspaceFileOmissionReason::Symlink
                        | WorkspaceFileOmissionReason::NotSupplied
                        | WorkspaceFileOmissionReason::NonUtf8Name
                ) || omission.path.to_str().is_none()
                    || omission_hides_source(Language::Php, omission)
                    || omission
                        .path
                        .file_name()
                        .is_some_and(|name| name == "composer.json" || name == "composer.lock"))
        }) {
            return Some(failed());
        }
        if php_files.is_empty() && projects.is_empty() {
            return None;
        }
        let locks: HashSet<_> = files
            .iter()
            .filter_map(|file| {
                let path = file.rel_path();
                let directory = path.parent().expect("lock has a parent");
                (path.file_name().is_some_and(|name| name == "composer.lock")
                    && !in_vendor(path)
                    && !projects.contains(directory))
                .then(|| directory.to_path_buf())
            })
            .collect();
        let mut entities = Vec::new();
        let mut target_ids = HashMap::default();
        let mut completeness = TopologyCompleteness::Complete;
        let mut directories: Vec<_> = projects.iter().collect();
        directories.sort();
        for directory in directories {
            let manifest = directory.join("composer.json");
            let Some(mut project) = composer_project(directory, &manifest) else {
                completeness = TopologyCompleteness::Incomplete;
                continue;
            };
            project.provenance.push(TopologyProvenance::new(
                &manifest,
                TopologyProvenanceKind::BuildModelLayout,
            ));
            let location = TopologyDefiningLocation::Target {
                project_id: project.id().clone(),
                target_kind: TargetKindTag::Default,
            };
            let Some(target) = TopologyEntity::new(
                TopologyBuildSystem::Composer,
                &location,
                "",
                TopologyEntityAttributes {
                    kind: TopologyEntityKind::Target,
                    name: project.name.clone(),
                    owner_id: Some(project.id().clone()),
                    root: project.root.clone(),
                    provenance: project.provenance.clone(),
                    completeness: TopologyCompleteness::Complete,
                },
            ) else {
                completeness = TopologyCompleteness::Incomplete;
                continue;
            };
            target_ids.insert(
                directory.clone(),
                (target.id().clone(), target.name.clone()),
            );
            entities.push(target);
            entities.push(project);
        }
        let ownership = php_files
            .into_iter()
            .map(|file| {
                let path = file.rel_path();
                if in_vendor(path) {
                    return FileOwnership::unowned(path, FileOwnershipState::Unresolved);
                }
                let mut owner = None;
                let mut stopped = false;
                for directory in path.ancestors() {
                    if vendor_roots.contains(directory) {
                        return FileOwnership::unowned(path, FileOwnershipState::Unresolved);
                    }
                    if !stopped {
                        if projects.contains(directory) {
                            owner = Some(directory);
                            stopped = true;
                        } else if locks.contains(directory) {
                            stopped = true;
                        }
                    }
                }
                match owner {
                    Some(directory) => match target_ids.get(directory) {
                        Some((id, name)) => FileOwnership {
                            file: path.to_path_buf(),
                            source_set: None,
                            target: Some(name.clone()),
                            source_set_id: None,
                            target_id: Some(id.clone()),
                            state: FileOwnershipState::Owned,
                        },
                        None => FileOwnership::unowned(path, FileOwnershipState::Unresolved),
                    },
                    None => FileOwnership::unowned(path, FileOwnershipState::Unresolved),
                }
            })
            .collect();
        if selected.get("php") != php.inner.selected_workspace_snapshots().get("php") {
            return Some(failed());
        }
        Some(WorkspaceTopology::new(
            entities,
            Vec::new(),
            ownership,
            SUPPORT.clone(),
            completeness,
        ))
    }
}

fn failed() -> WorkspaceTopology {
    let mut topology = WorkspaceTopology::incomplete(SUPPORT.clone());
    topology.mark_provider_failed();
    topology
}
