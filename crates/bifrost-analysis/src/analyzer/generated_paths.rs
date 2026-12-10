//! Analysis owns packs configuration; core receives only generated directories.
use super::Project;
use std::path::{Path, PathBuf};

pub fn configured_directories(root: &Path) -> Vec<PathBuf> {
    let config = super::packs_document::load_workspace_packs_config_at(root)
        .ok()
        .flatten();
    directories_for(config.as_ref(), Some(root), root)
}

/// The generated directories of `project`'s configuration. A tree-backed
/// project reads its packs document through the tree and the host, and resolves
/// a configured catalog beneath the host's root, never beneath its synthetic
/// `root()`; a host without a root contributes no catalog directory.
pub fn configured_directories_for_project(project: &dyn Project) -> Vec<PathBuf> {
    let config = super::packs_document::load_workspace_packs_config_for_project(project)
        .ok()
        .flatten();
    let catalog_base = match project.host_external_context() {
        None => Some(project.root()),
        Some(host) => host.host_root.as_deref(),
    };
    directories_for(config.as_ref(), catalog_base, project.root())
}

fn directories_for(
    config: Option<&super::packs_document::WorkspacePacksConfig>,
    catalog_base: Option<&Path>,
    root: &Path,
) -> Vec<PathBuf> {
    if let Some(catalog) = config.and_then(|config| config.catalog())
        && let Some(base) = catalog_base
    {
        return vec![base.join(catalog)];
    }
    // The normal default catalog is already beneath the Project's effective
    // analyzer cache. Do not rediscover Git here: watcher setup can run on an
    // untrusted gitdir/commondir whose authority has just been refused.
    // Only the independent semantic-pack cache override adds a new namespace.
    std::env::var_os(super::semantic_model::catalog::SEMANTIC_PACK_CACHE_ROOT_ENV)
        .filter(|value| !value.is_empty())
        .map(|directory| {
            let directory = PathBuf::from(directory);
            let directory = if directory.is_absolute() {
                directory
            } else {
                std::env::current_dir()
                    .expect("workspace collection has a current directory")
                    .join(directory)
            };
            super::semantic_model::catalog::default_semantic_pack_catalog_root_with_override(
                root,
                Some(directory.into_os_string()),
            )
        })
        .into_iter()
        .collect()
}

pub fn refresh_project(project: &dyn Project) {
    project.configure_generated_directories(&configured_directories_for_project(project));
}

/// Root-only entry points have no Project yet; configure their one enumeration
/// snapshot before any selected source set or dependency receipt is captured.
pub fn collect_workspace_files(
    root: &Path,
) -> std::io::Result<brokk_bifrost_core::analyzer::project::WorkspaceFileListing> {
    let mut owned = brokk_bifrost_core::analyzer_owned_paths::AnalyzerOwnedPaths::new(root);
    for directory in configured_directories(root) {
        owned = owned.with_generated_directory(directory);
    }
    brokk_bifrost_core::analyzer::project::collect_workspace_files_with_owned_paths(root, &owned)
}
