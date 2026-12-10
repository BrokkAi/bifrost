//! Positive, broad-only Cargo target discovery from selected manifest and source listings.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::target_discovery::target_discovery_reasons;
use super::{RustCargoPackageEdition, RustSelectedManifestMount, normalize_selected_path};

// Closed keys from https://doc.rust-lang.org/cargo/reference/manifest.html,
// https://doc.rust-lang.org/cargo/reference/cargo-targets.html, and
// https://doc.rust-lang.org/cargo/reference/workspaces.html. Unknown keys fail closed.
const TARGET_KEYS: &[&str] = &[
    "name",
    "path",
    "crate-type",
    "required-features",
    "harness",
    "test",
    "doctest",
    "bench",
    "doc",
    "proc-macro",
    "plugin",
    "edition",
];
const PACKAGE_KEYS: &[&str] = &[
    "name",
    "version",
    "authors",
    "edition",
    "rust-version",
    "description",
    "documentation",
    "readme",
    "homepage",
    "repository",
    "license",
    "license-file",
    "keywords",
    "categories",
    "workspace",
    "build",
    "links",
    "exclude",
    "include",
    "publish",
    "metadata",
    "default-run",
    "autolib",
    "autobins",
    "autoexamples",
    "autotests",
    "autobenches",
    "resolver",
    "im-a-teapot",
];
const WORKSPACE_KEYS: &[&str] = &[
    "resolver",
    "members",
    "exclude",
    "default-members",
    "package",
    "dependencies",
    "lints",
    "metadata",
];

fn known_keys(value: &toml::Value, keys: &[&str]) -> bool {
    value
        .as_table()
        .is_some_and(|table| table.keys().all(|key| keys.contains(&key.as_str())))
}

// Keep every settings gap on its own manifest before a context selects inputs.
pub(super) fn manifest_schema_and_edition_supported(
    manifest: &RustSelectedManifestMount,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
) -> bool {
    let document = &manifest.document;
    if document.get("cargo-features").is_some() {
        return false;
    }
    for key in ["package", "workspace", "lib"] {
        if let Some(value) = document.get(key) {
            let keys = match key {
                "package" => PACKAGE_KEYS,
                "workspace" => WORKSPACE_KEYS,
                _ => TARGET_KEYS,
            };
            if !known_keys(value, keys) {
                return false;
            }
        }
    }
    for key in ["bin", "example", "test", "bench"] {
        if let Some(value) = document.get(key) {
            let Some(targets) = value.as_array() else {
                return false;
            };
            if !targets.iter().all(|target| known_keys(target, TARGET_KEYS)) {
                return false;
            }
        }
    }
    if let Some(package) = manifest.facts.package.as_ref()
        && package.edition == RustCargoPackageEdition::Workspace
    {
        let workspace = crate::cargo_routes::cargo_workspace_manifest_directory(
            Path::new(""),
            manifest.relative_path.parent().expect("manifest directory"),
            &manifest.document,
            cargo_manifests,
        )
        .and_then(|root| manifests.get(&root.join("Cargo.toml")));
        if workspace
            .and_then(|root| root.facts.workspace_package_edition)
            .is_none()
        {
            return false;
        }
    }
    true
}

/// Poisoned workspace root boundary for a manifest-scoped partial Rust unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestPartialScope {
    /// Scoped to a non-root ancestor directory that covers the unit's own
    /// manifest directory, its own Cargo workspace root, and any matching or
    /// undecidable ancestor workspace root.
    Directory(String),
    /// Must fail closed globally (poisons repository root `""`, a non-ancestor
    /// workspace root, or disjoint workspace roots).
    Global,
}

fn is_strict_ancestor_dir(ancestor: &Path, descendant: &Path) -> bool {
    ancestor != descendant && (ancestor.as_os_str().is_empty() || descendant.starts_with(ancestor))
}

fn workspace_membership_undecidable(manifest: &RustSelectedManifestMount) -> bool {
    let Some(workspace) = manifest.document.get("workspace") else {
        return false;
    };
    let Some(table) = workspace.as_table() else {
        return true;
    };
    for key in ["members", "exclude"] {
        if let Some(value) = table.get(key) {
            let Some(entries) = value.as_array() else {
                return true;
            };
            if !entries.iter().all(|entry| entry.as_str().is_some()) {
                return true;
            }
        }
    }
    false
}

/// Compute the sound workspace-root boundary for a manifest-scoped partial unit.
///
/// Covers:
/// - the unit's own manifest directory `M` (or `dirname(root_path)` for detached units),
/// - its own Cargo workspace root directory `W_own`,
/// - any other parsed workspace manifest whose `members` pattern matches `M`
///   and does not exclude `M`, and
/// - any failed or undecidable ancestor manifest above `M`.
///
/// Escalates to `ManifestPartialScope::Global` if any poisoned root is the
/// repository root `""`, is not an ancestor of `M`, or if poisoned roots are
/// disjoint.
pub fn rust_manifest_partial_scope(
    unit_manifest_path: Option<&Path>,
    unit_root_path: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    failed: &BTreeSet<PathBuf>,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
) -> ManifestPartialScope {
    let own_dir = unit_manifest_path
        .and_then(Path::parent)
        .or_else(|| unit_root_path.parent())
        .unwrap_or_else(|| Path::new(""));
    let mut poisoned_roots = vec![own_dir.to_path_buf()];

    // If the manifest explicitly names `package.workspace`, poison that
    // workspace root directly (even if the workspace manifest does not list it
    // in `members`). If `package.workspace` is malformed or cannot be resolved,
    // fail closed globally. Implicit ancestor workspaces are checked below via
    // actual membership (`members`/`exclude`) or undecidable-ancestor escalation.
    if let Some(manifest) = unit_manifest_path.and_then(|path| manifests.get(path))
        && let Some(explicit_value) = manifest
            .document
            .get("package")
            .and_then(|package| package.get("workspace"))
    {
        let Some(explicit_ws) = explicit_value.as_str().and_then(|_| {
            crate::cargo_routes::cargo_workspace_manifest_directory(
                Path::new(""),
                own_dir,
                &manifest.document,
                cargo_manifests,
            )
        }) else {
            return ManifestPartialScope::Global;
        };
        poisoned_roots.push(explicit_ws);
    }

    for (w_path, w_mount) in manifests {
        if !w_mount.facts.is_workspace {
            continue;
        }
        let w_dir = w_path.parent().unwrap_or_else(|| Path::new(""));
        let claimed = if own_dir.starts_with(w_dir) {
            super::cargo_workspace_claims_package(w_dir, &w_mount.facts, own_dir)
        } else {
            true
        };
        if claimed
            && w_mount.facts.workspace_members.iter().any(|member| {
                super::crate_inventory::workspace_member_pattern_matches(w_dir, member, own_dir)
            })
        {
            poisoned_roots.push(w_dir.to_path_buf());
        }
    }

    for f_path in failed {
        let f_dir = f_path.parent().unwrap_or_else(|| Path::new(""));
        if is_strict_ancestor_dir(f_dir, own_dir) {
            poisoned_roots.push(f_dir.to_path_buf());
        }
    }

    for (a_path, a_mount) in manifests {
        let a_dir = a_path.parent().unwrap_or_else(|| Path::new(""));
        if is_strict_ancestor_dir(a_dir, own_dir)
            && (!manifest_schema_and_edition_supported(a_mount, manifests, cargo_manifests)
                || workspace_membership_undecidable(a_mount))
        {
            poisoned_roots.push(a_dir.to_path_buf());
        }
    }

    let mut shallowest: Option<&Path> = None;
    for root in &poisoned_roots {
        if root.as_os_str().is_empty() || !own_dir.starts_with(root) {
            return ManifestPartialScope::Global;
        }
        if shallowest.is_none_or(|best| root.components().count() < best.components().count()) {
            shallowest = Some(root.as_path());
        }
    }

    match shallowest {
        Some(dir) if !dir.as_os_str().is_empty() => {
            ManifestPartialScope::Directory(dir.to_string_lossy().replace('\\', "/"))
        }
        _ => ManifestPartialScope::Global,
    }
}

/// Whether manifest-defined roots and workspace discovery for a context have
/// positive witnesses in the selected listing. Selected and broad context
/// publications share this fold. The broad publisher separately requires a
/// complete source-listing certificate.
/// Evaluate the listing-wide reasons and Cargo directory index once, then
/// select each context's manifest closure and retained failures from those shared inputs.
pub fn rust_broad_target_discovery_completeness(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<PathBuf>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    failed: &BTreeSet<PathBuf>,
) -> BTreeMap<PathBuf, bool> {
    let cargo_manifests = super::target_discovery::cargo_manifest_documents(manifests);
    let failures = if manifests.values().any(|mount| {
        mount
            .facts
            .dependencies
            .iter()
            .any(|dependency| dependency.workspace_inherited)
    }) {
        super::crate_inventory::workspace_seed_members_with_check(
            Path::new(""),
            manifests,
            &cargo_manifests,
            &mut || Ok(()),
        )
        .and_then(|(roots, _)| {
            super::crate_inventory::workspace_failures_from_inputs(
                Path::new(""),
                manifests,
                &cargo_manifests,
                &roots,
                configuration,
                &BTreeSet::new(),
                &mut || Ok(()),
            )
        })
        .ok()
    } else {
        Some(super::RustSelectedWorkspaceFailures::default())
    };
    broad_discovery_with_failures(
        manifests,
        sources,
        configuration,
        failed,
        &cargo_manifests,
        failures.as_ref(),
        &mut || Ok(()),
    )
    .expect("always-live broad discovery")
}

/// Apply the workspace failure view already computed for this acquisition.
pub fn rust_broad_target_discovery_completeness_with_workspace_failures(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<PathBuf>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    failed: &BTreeSet<PathBuf>,
    failures: &super::RustSelectedWorkspaceFailures,
) -> BTreeMap<PathBuf, bool> {
    rust_broad_target_discovery_completeness_with_workspace_failures_and_check(
        manifests,
        sources,
        configuration,
        failed,
        failures,
        &mut || Ok(()),
    )
    .expect("always-live broad discovery")
}

/// Cancellable broad discovery using the selected failure view.
pub fn rust_broad_target_discovery_completeness_with_workspace_failures_and_check(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<PathBuf>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    failed: &BTreeSet<PathBuf>,
    failures: &super::RustSelectedWorkspaceFailures,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeMap<PathBuf, bool>, String> {
    check()?;
    let cargo_manifests = super::target_discovery::cargo_manifest_documents(manifests);
    broad_discovery_with_failures(
        manifests,
        sources,
        configuration,
        failed,
        &cargo_manifests,
        Some(failures),
        check,
    )
}

#[allow(clippy::too_many_arguments)]
fn broad_discovery_with_failures(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<PathBuf>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    failed: &BTreeSet<PathBuf>,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
    failures: Option<&super::RustSelectedWorkspaceFailures>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeMap<PathBuf, bool>, String> {
    check()?;
    let mut completeness = manifest_discovery_completeness_with_check(
        manifests,
        sources,
        configuration,
        cargo_manifests,
        check,
    )?;
    let validate_contexts = failures.is_none_or(|failures| !failures.failed_roots().is_empty())
        || manifests
            .values()
            .any(super::crate_inventory::has_inherited_dependency);
    let root_members = if validate_contexts {
        super::crate_inventory::workspace_member_manifests_with_check(
            manifests,
            cargo_manifests,
            configuration,
            check,
        )?
    } else {
        BTreeMap::new()
    };
    let mut root_failures = BTreeMap::new();
    for (path, complete) in &mut completeness {
        check()?;
        let scope_complete = if let Some(failures) = failures {
            if validate_contexts {
                super::crate_inventory::workspace_failure_for_context(
                    path,
                    manifests,
                    cargo_manifests,
                    &root_members,
                    configuration,
                    failures,
                    &mut root_failures,
                    check,
                )?
                .is_none()
            } else {
                true
            }
        } else {
            false
        };
        *complete = *complete
            && scope_complete
            && !manifest_errors_affect_context_with_check(
                path,
                manifests,
                configuration,
                cargo_manifests,
                failed,
                check,
            )?;
    }
    check()?;
    Ok(completeness)
}

/// Attribute retained manifest failures through the same context closure as
/// target discovery, including identities whose bytes could not be parsed.
fn manifest_errors_affect_context_with_check(
    path: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
    failed: &BTreeSet<PathBuf>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<bool, String> {
    if failed.is_empty() {
        return Ok(false);
    }
    let closure = broad_manifest_closure_with_check(
        &manifests[path],
        manifests,
        configuration,
        cargo_manifests,
        check,
    )?;
    if closure.iter().any(|path| failed.contains(path)) {
        return Ok(true);
    }
    for manifest in closure.iter().filter_map(|path| manifests.get(path)) {
        check()?;
        let directory = manifest.relative_path.parent().expect("manifest directory");
        for (_, _, table) in
            crate::cargo_routes::cargo_dependency_tables_with_kind(&manifest.document)
        {
            for (name, value) in table {
                check()?;
                if crate::cargo_routes::cargo_expected_dependency_patch_manifests(
                    directory,
                    &manifest.document,
                    name,
                    value,
                    cargo_manifests,
                    configuration,
                )
                .iter()
                .any(|path| failed.contains(path))
                {
                    return Ok(true);
                }
            }
        }
        if manifest.facts.is_workspace {
            for path in failed {
                check()?;
                let candidate = path.parent().expect("manifest directory");
                if super::cargo_workspace_claims_package(directory, &manifest.facts, candidate)
                    && manifest.facts.workspace_members.iter().any(|member| {
                        super::crate_inventory::workspace_member_pattern_matches(
                            directory, member, candidate,
                        )
                    })
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(super) fn manifest_discovery_completeness_with_check(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<PathBuf>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeMap<PathBuf, bool>, String> {
    check()?;
    let source_paths: BTreeSet<&Path> = sources.iter().map(PathBuf::as_path).collect();
    let mut stopped = None;
    let target_candidates =
        super::target_directory_sources(source_paths.iter().copied(), &mut |_| match check() {
            Ok(()) => true,
            Err(error) => {
                stopped = Some(error);
                false
            }
        });
    let Some(target_candidates) = target_candidates else {
        return Err(stopped.unwrap_or_else(|| "target discovery stopped".into()));
    };
    check()?;
    let mut reasons =
        target_discovery_reasons(manifests, &source_paths, configuration, cargo_manifests);
    check()?;
    let mut stopped = None;
    let invalid = super::target_discovery::invalid_cargo_target_gaps(
        manifests,
        &source_paths,
        &target_candidates,
        &mut |_| match check() {
            Ok(()) => true,
            Err(error) => {
                stopped = Some(error);
                false
            }
        },
    );
    let Some(invalid) = invalid else {
        return Err(stopped.unwrap_or_else(|| "target discovery stopped".into()));
    };
    reasons.extend(invalid);
    let mut completeness = BTreeMap::new();
    for (path, manifest) in manifests {
        check()?;
        let closure = broad_manifest_closure_with_check(
            manifest,
            manifests,
            configuration,
            cargo_manifests,
            check,
        )?;
        completeness.insert(
            path.clone(),
            reasons.keys().all(|path| !closure.contains(path)),
        );
    }
    Ok(completeness)
}

// One context reads its own manifest, its workspace root and recursively its
// dependencies' manifests. Workspace siblings are discovery witnesses, not
// target inputs. Keep roots in the closure so missing members fail closed.
pub(super) fn broad_manifest_closure(
    manifest: &RustSelectedManifestMount,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
) -> BTreeSet<PathBuf> {
    broad_manifest_closure_with_check(
        manifest,
        manifests,
        configuration,
        cargo_manifests,
        &mut || Ok(()),
    )
    .expect("always-live broad manifest closure")
}

fn broad_manifest_closure_with_check(
    manifest: &RustSelectedManifestMount,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeSet<PathBuf>, String> {
    use crate::cargo_routes::{
        cargo_dependency_tables_with_kind, cargo_workspace_manifest_directory,
    };
    let mut closure = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut pending = vec![manifest.relative_path.clone()];
    while let Some(path) = pending.pop() {
        check()?;
        if !visited.insert(path.clone()) {
            continue;
        }
        closure.insert(path.clone());
        let Some(current) = manifests.get(&path) else {
            continue;
        };
        if let Some(root) = cargo_workspace_manifest_directory(
            Path::new(""),
            path.parent().expect("manifest directory"),
            &current.document,
            cargo_manifests,
        ) {
            let root = root.join("Cargo.toml");
            // Retain required roots even when their bytes failed to parse.
            closure.insert(root);
        }
        for (_, _, table) in cargo_dependency_tables_with_kind(&current.document) {
            for (name, value) in table {
                check()?;
                if let Some(directory) = crate::cargo_routes::cargo_dependency_directory_with(
                    Path::new(""),
                    path.parent().expect("manifest directory"),
                    &current.document,
                    name,
                    value,
                    cargo_manifests,
                    configuration,
                    &mut normalize_selected_path,
                ) {
                    pending.push(directory.join("Cargo.toml"));
                }
            }
        }
    }
    Ok(closure)
}

/// Whether any persisted Rust source-listing failure can hide Cargo discovery
/// inputs (own targets, workspace members, transitive path-dependency manifests
/// and targets, or `[patch]` manifests and targets) for each manifest's broad
/// discovery closure. Global or unrecognized failures affect every manifest.
pub fn rust_listing_failures_affect_cargo(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    failures: &[(String, String)],
) -> BTreeMap<PathBuf, bool> {
    use crate::cargo_routes::{
        cargo_dependency_tables_with_kind, cargo_expected_dependency_patch_manifests,
        rust_listing_failure_is_path_bounded, rust_omission_path_key,
    };
    if failures.is_empty() {
        return manifests.keys().map(|path| (path.clone(), false)).collect();
    }
    if failures
        .iter()
        .any(|(prefix, reason)| !rust_listing_failure_is_path_bounded(prefix, reason))
    {
        return manifests.keys().map(|path| (path.clone(), true)).collect();
    }
    let cargo_manifests = super::target_discovery::cargo_manifest_documents(manifests);
    let prefixes: Vec<(&Path, PathBuf)> = failures
        .iter()
        .map(|(prefix, _)| {
            (
                Path::new(prefix.as_str()),
                PathBuf::from(rust_omission_path_key(prefix)),
            )
        })
        .collect();
    manifests
        .iter()
        .map(|(path, manifest)| {
            let closure =
                broad_manifest_closure(manifest, manifests, configuration, &cargo_manifests);
            let affected = closure.iter().any(|closure_path| {
                let folded_closure =
                    PathBuf::from(rust_omission_path_key(&closure_path.to_string_lossy()));
                if prefixes
                    .iter()
                    .any(|(_, folded_prefix)| folded_closure.starts_with(folded_prefix))
                {
                    return true;
                }
                let Some(dep_manifest) = manifests.get(closure_path) else {
                    return false;
                };
                if prefixes.iter().any(|(raw_prefix, _)| {
                    rust_directory_omission_affects_cargo(dep_manifest, manifests, raw_prefix)
                }) {
                    return true;
                }
                let directory = dep_manifest.relative_path.parent().unwrap_or(Path::new(""));
                cargo_dependency_tables_with_kind(&dep_manifest.document)
                    .iter()
                    .any(|(_, _, table)| {
                        table.iter().any(|(name, value)| {
                            cargo_expected_dependency_patch_manifests(
                                directory,
                                &dep_manifest.document,
                                name,
                                value,
                                &cargo_manifests,
                                configuration,
                            )
                            .iter()
                            .any(|patch_path| {
                                let folded_patch = PathBuf::from(rust_omission_path_key(
                                    &patch_path.to_string_lossy(),
                                ));
                                if prefixes.iter().any(|(_, folded_prefix)| {
                                    folded_patch.starts_with(folded_prefix)
                                }) {
                                    return true;
                                }
                                manifests.get(patch_path).is_some_and(|patch_manifest| {
                                    prefixes.iter().any(|(raw_prefix, _)| {
                                        rust_directory_omission_affects_cargo(
                                            patch_manifest,
                                            manifests,
                                            raw_prefix,
                                        )
                                    })
                                })
                            })
                        })
                    })
            });
            (path.clone(), affected)
        })
        .collect()
}

/// Whether an omitted directory can hide Cargo inputs for this package or a
/// workspace member. Module and include routes are checked by the topology walk.
/// The prefix is a workspace-relative directory from the listing certificate.
pub fn rust_directory_omission_affects_cargo(
    manifest: &RustSelectedManifestMount,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    prefix: &Path,
) -> bool {
    use crate::cargo_routes::rust_omission_path_key;
    let directory = manifest.relative_path.parent().unwrap_or(Path::new(""));
    let prefix = PathBuf::from(rust_omission_path_key(&prefix.to_string_lossy()));
    if Path::new(&rust_omission_path_key(
        &manifest.relative_path.to_string_lossy(),
    ))
    .starts_with(&prefix)
    {
        return true;
    }
    // Default target locations are checked whatever the auto-discovery
    // switches and the edition-2015 explicit-target rule say: the implicit
    // library root src/lib.rs is discovered independently of autobins, and a
    // [[bin]], [[example]], [[test]] or [[bench]] without a path defaults into
    // these same locations. An omission that could hold a default root keeps
    // the topology incomplete.
    for root in ["src/lib.rs", "src/main.rs"] {
        let root = PathBuf::from(rust_omission_path_key(
            &directory.join(root).to_string_lossy(),
        ));
        if root.starts_with(&prefix) {
            return true;
        }
    }
    for candidate in ["src/bin", "examples", "tests", "benches"] {
        let candidate = PathBuf::from(rust_omission_path_key(
            &directory.join(candidate).to_string_lossy(),
        ));
        // The directory itself, a direct child (`*/name.rs` or `*/name/`), or
        // a file omission at `*/name/main.rs` can hide a target root accepted
        // by auto_cargo_target_kind.
        if candidate.starts_with(&prefix)
            || prefix.strip_prefix(&candidate).is_ok_and(|relative| {
                let count = relative.components().count();
                count <= 1
                    || (count == 2 && relative.file_name().is_some_and(|name| name == "main.rs"))
            })
        {
            return true;
        }
    }
    for key in ["lib", "bin", "example", "test", "bench"] {
        let Some(value) = manifest.document.get(key) else {
            continue;
        };
        let targets = value
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(std::slice::from_ref(value));
        for target in targets {
            if let Some(path) = target.get("path").and_then(toml::Value::as_str) {
                let Some(candidate) = normalize_selected_path(directory, Path::new(path)) else {
                    return true;
                };
                if Path::new(&rust_omission_path_key(&candidate.to_string_lossy()))
                    .starts_with(&prefix)
                {
                    return true;
                }
            }
        }
    }
    for workspace in manifests.values().filter(|mount| mount.facts.is_workspace) {
        let directory = workspace.relative_path.parent().unwrap_or(Path::new(""));
        for member in &workspace.facts.workspace_members {
            let Some(member) = normalize_selected_path(directory, member) else {
                return true;
            };
            let member = PathBuf::from(rust_omission_path_key(&member.to_string_lossy()));
            let match_options = glob::MatchOptions {
                require_literal_separator: true,
                ..Default::default()
            };
            // A file omission directly on a member's `Cargo.toml` (for example
            // `crates/new_crate/Cargo.toml`) hides that workspace member even
            // though `member` itself matches only the member directory.
            if prefix.file_name().is_some_and(|name| name == "cargo.toml")
                && let Some(manifest_dir) = prefix.parent()
                && glob::Pattern::new(&member.to_string_lossy())
                    .is_ok_and(|pattern| pattern.matches_path_with(manifest_dir, match_options))
            {
                return true;
            }
            // A member pattern can continue below the omitted directory. Match
            // its ancestor patterns against the prefix, rather than requiring
            // the full member directory to have been enumerated already.
            for ancestor in member.ancestors() {
                if glob::Pattern::new(&ancestor.to_string_lossy())
                    .is_ok_and(|pattern| pattern.matches_path_with(&prefix, match_options))
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11799: dependency schema and inherited-edition gaps escaped context completeness"
    )]
    fn dependency_manifest_settings_stay_in_the_manifest_closure() {
        for helper_source in [
            "cargo-features=['future-targets']\n[package]\nname='helper'\nversion='0.1.0'",
            "[package]\nname='helper'\nversion='0.1.0'\nedition={workspace=true}",
        ] {
            let mounts = [
                (
                    "Cargo.toml",
                    "[workspace]\nmembers=['app','helper','other']",
                ),
                (
                    "app/Cargo.toml",
                    "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper={path='../helper'}",
                ),
                ("helper/Cargo.toml", helper_source),
                (
                    "other/Cargo.toml",
                    "[package]\nname='other'\nversion='0.1.0'",
                ),
            ];
            let manifests: BTreeMap<_, _> = mounts
                .into_iter()
                .map(|(path, source)| {
                    let manifest = RustSelectedManifestMount::from_source(path, source).unwrap();
                    (manifest.relative_path.clone(), manifest)
                })
                .collect();
            let sources = ["app/src/lib.rs", "helper/src/lib.rs", "other/src/lib.rs"]
                .into_iter()
                .map(PathBuf::from)
                .collect();
            assert!(
                !rust_broad_target_discovery_completeness(
                    &manifests,
                    &sources,
                    &Default::default(),
                    &BTreeSet::new(),
                )[&manifests[Path::new("app/Cargo.toml")].relative_path],
                "{helper_source}"
            );
            assert!(
                rust_broad_target_discovery_completeness(
                    &manifests,
                    &sources,
                    &Default::default(),
                    &BTreeSet::new()
                )[&manifests[Path::new("other/Cargo.toml")].relative_path],
                "{helper_source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11799: member filtering dropped a non-member package's own missing dependency"
    )]
    fn non_member_dependency_gap_stays_on_its_own_context() {
        let mounts = [
            ("Cargo.toml", "[workspace]\nmembers=['app']"),
            ("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'"),
            (
                "fixture/Cargo.toml",
                "[package]\nname='fixture'\nversion='0.1.0'\n[dependencies]\nmissing={path='missing'}",
            ),
        ];
        let manifests: BTreeMap<_, _> = mounts
            .into_iter()
            .map(|(path, source)| {
                let manifest = RustSelectedManifestMount::from_source(path, source).unwrap();
                (manifest.relative_path.clone(), manifest)
            })
            .collect();
        assert!(
            rust_broad_target_discovery_completeness(
                &manifests,
                &BTreeSet::new(),
                &Default::default(),
                &BTreeSet::new(),
            )[&manifests[Path::new("app/Cargo.toml")].relative_path]
        );
        assert!(
            !rust_broad_target_discovery_completeness(
                &manifests,
                &BTreeSet::new(),
                &Default::default(),
                &BTreeSet::new(),
            )[&manifests[Path::new("fixture/Cargo.toml")].relative_path]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11799: configured patches omitted local dependency discovery failures"
    )]
    fn configured_patch_dependency_keeps_context_incomplete() {
        let app = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='0.1'",
        )
        .unwrap();
        let helper = RustSelectedManifestMount::from_source(
            "helper/Cargo.toml",
            "[package]\nname='helper'\nversion='0.1.0'\nbuild='build.rs'",
        )
        .unwrap();
        let manifests = [app.clone(), helper]
            .into_iter()
            .map(|m| (m.relative_path.clone(), m))
            .collect();
        let configuration = crate::cargo_config::RustCargoConfiguration::from_files([(
            PathBuf::from(".cargo/config.toml"),
            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                b"[patch.crates-io]\nhelper={path='helper'}",
            )
            .unwrap(),
        )]);
        assert!(
            !super::rust_broad_target_discovery_completeness(
                &manifests,
                &BTreeSet::new(),
                &configuration,
                &BTreeSet::new(),
            )[&app.relative_path]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11799: a missing implicit member was not attributed to workspace discovery"
    )]
    fn missing_implicit_member_taints_sibling_context() {
        let mounts = [
            ("Cargo.toml", "[workspace]\nmembers=['app','other']"),
            ("app/Cargo.toml", "[package]\nname='app'\nversion='0.1.0'"),
            (
                "other/Cargo.toml",
                "[package]\nname='other'\nversion='0.1.0'\n[dependencies]\nhelper={path='../helper'}",
            ),
        ];
        let manifests: BTreeMap<_, _> = mounts
            .into_iter()
            .map(|(p, s)| {
                let m = RustSelectedManifestMount::from_source(p, s).unwrap();
                (m.relative_path.clone(), m)
            })
            .collect();
        assert!(
            !rust_broad_target_discovery_completeness(
                &manifests,
                &BTreeSet::new(),
                &Default::default(),
                &BTreeSet::new(),
            )[&manifests[Path::new("app/Cargo.toml")].relative_path]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11799: an unrelated fixture manifest made every Rust context broad-incomplete"
    )]
    fn broad_completeness_manifest_closure() {
        let root = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[workspace]\nmembers=['app','other']",
        )
        .unwrap();
        let app = RustSelectedManifestMount::from_source(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'",
        )
        .unwrap();
        let broken = |path| {
            RustSelectedManifestMount::from_source(
                path,
                "[package]\nname='broken'\nversion='0.1.0'\nbuild='build.rs'",
            )
            .unwrap()
        };
        let mut manifests: BTreeMap<_, _> = [
            root,
            app.clone(),
            broken("other/Cargo.toml"),
            broken("tests/fixture/Cargo.toml"),
        ]
        .into_iter()
        .map(|m| (m.relative_path.clone(), m))
        .collect();
        let sources = [
            PathBuf::from("app/src/lib.rs"),
            PathBuf::from("other/src/lib.rs"),
        ]
        .into_iter()
        .collect();
        assert!(
            rust_broad_target_discovery_completeness(
                &manifests,
                &sources,
                &Default::default(),
                &BTreeSet::new()
            )[&app.relative_path],
            "unrelated member and non-member targets must not taint app"
        );
        assert!(
            !rust_broad_target_discovery_completeness(
                &manifests,
                &sources,
                &Default::default(),
                &BTreeSet::new()
            )[&manifests[Path::new("other/Cargo.toml")].relative_path],
            "own absent target"
        );
        let dependent = RustSelectedManifestMount::from_source(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nbroken={path='../other'}",
        )
        .unwrap();
        manifests.insert(dependent.relative_path.clone(), dependent.clone());
        assert!(
            !rust_broad_target_discovery_completeness(
                &manifests,
                &sources,
                &Default::default(),
                &BTreeSet::new()
            )[&dependent.relative_path],
            "path dependency absent target"
        );
        manifests.insert(app.relative_path.clone(), app.clone());
        manifests.remove(Path::new("other/Cargo.toml"));
        assert!(
            !rust_broad_target_discovery_completeness(
                &manifests,
                &sources,
                &Default::default(),
                &BTreeSet::new()
            )[&app.relative_path],
            "workspace member discovery gap"
        );
    }

    #[test]
    fn broad_discovery_manifest_and_listing_controls() {
        let cases: &[(&str, &[&str], bool)] = &[
            (
                "[package]\nname = 'plain'\nversion = '0.1.0'",
                &["src/lib.rs"],
                true,
            ),
            (
                "[package]\nname = 'plain'\nversion = '0.1.0'\n[[bin]]\nname = 'gone'\npath = 'src/gone.rs'",
                &["src/lib.rs"],
                false,
            ),
            (
                "[package]\nname = 'plain'\nversion = '0.1.0'\n[[bin]]\nname = 'ok'\npath = 'src/main.rs'\nmystery = true",
                &["src/main.rs"],
                false,
            ),
            (
                "[package]\nname = 'plain'\nversion = '0.1.0'\n[[bin]]\nname = 'ok'\npath = 'src/main.rs'\nharness = false",
                &["src/main.rs"],
                true,
            ),
            (
                "cargo-features = ['test']\n[package]\nname = 'plain'\nversion = '0.1.0'",
                &["src/lib.rs"],
                false,
            ),
            (
                "[package]\nname = 'plain'\nversion = '0.1.0'\nedition = '2015'\n[[bin]]\nname = 'ok'\npath = 'src/main.rs'",
                &["src/main.rs", "src/bin/x.rs"],
                true,
            ),
            ("[workspace]\nmembers = [42]", &[], false),
            ("[workspace]\nmembers = ['[bad']", &[], false),
        ];
        for (source, paths, expected) in cases {
            let manifest = RustSelectedManifestMount::from_source("Cargo.toml", source).unwrap();
            let manifests = BTreeMap::from([(PathBuf::from("Cargo.toml"), manifest.clone())]);
            let sources = paths.iter().map(PathBuf::from).collect();
            assert_eq!(
                rust_broad_target_discovery_completeness(
                    &manifests,
                    &sources,
                    &Default::default(),
                    &BTreeSet::new()
                )[&manifest.relative_path],
                *expected,
                "{source}"
            );
        }
    }

    #[test]
    fn path_dependency_is_an_implicit_workspace_member() {
        let root =
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nmembers = ['app']")
                .unwrap();
        let app = RustSelectedManifestMount::from_source("app/Cargo.toml", "[package]\nname = 'app'\nversion = '0.1.0'\n[dependencies]\nhelper = { path = '../helper' }").unwrap();
        let helper = RustSelectedManifestMount::from_source(
            "helper/Cargo.toml",
            "[package]\nname = 'helper'\nversion = '0.1.0'",
        )
        .unwrap();
        let manifests = BTreeMap::from([
            (root.relative_path.clone(), root),
            (app.relative_path.clone(), app.clone()),
            (helper.relative_path.clone(), helper),
        ]);
        assert!(
            rust_broad_target_discovery_completeness(
                &manifests,
                &BTreeSet::new(),
                &Default::default(),
                &BTreeSet::new(),
            )[&app.relative_path]
        );
        let mut missing = manifests.clone();
        missing.remove(Path::new("helper/Cargo.toml"));
        assert!(
            !rust_broad_target_discovery_completeness(
                &missing,
                &BTreeSet::new(),
                &Default::default(),
                &BTreeSet::new(),
            )[&app.relative_path]
        );
        let malformed_root =
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nmembers = [42]")
                .unwrap();
        let mut malformed = manifests;
        malformed.insert(PathBuf::from("Cargo.toml"), malformed_root);
        assert!(
            !rust_broad_target_discovery_completeness(
                &malformed,
                &BTreeSet::new(),
                &Default::default(),
                &BTreeSet::new(),
            )[&app.relative_path]
        );
    }

    #[test]
    fn rust_directory_omission_affects_cargo_catches_manifest_and_targets_only() {
        let workspace = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        let app = RustSelectedManifestMount::from_source(
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let manifests = BTreeMap::from([
            (workspace.relative_path.clone(), workspace),
            (app.relative_path.clone(), app.clone()),
        ]);

        assert!(
            rust_directory_omission_affects_cargo(
                &app,
                &manifests,
                Path::new("crates/app/Cargo.toml"),
            ),
            "omission directly on Cargo.toml must affect the package"
        );
        assert!(
            rust_directory_omission_affects_cargo(&app, &manifests, Path::new("crates/app/src")),
            "omission on src directory must affect the package"
        );
        assert!(
            rust_directory_omission_affects_cargo(
                &app,
                &manifests,
                Path::new("crates/app/src/bin/tool"),
            ),
            "omission on default bin target must affect the package"
        );
        assert!(
            rust_directory_omission_affects_cargo(
                &app,
                &manifests,
                Path::new("crates/app/src/bin/tool/main.rs"),
            ),
            "file omission on nested default bin main.rs must affect the package"
        );
        assert!(
            rust_directory_omission_affects_cargo(
                &app,
                &manifests,
                Path::new("crates/new_member/Cargo.toml"),
            ),
            "file omission on a workspace member's Cargo.toml must affect workspace packages"
        );
        assert!(
            !rust_directory_omission_affects_cargo(
                &app,
                &manifests,
                Path::new(".agents/records/foo/target"),
            ),
            "unrelated omission must not affect the package"
        );
    }

    #[test]
    fn rust_listing_failures_affect_cargo_attributes_path_dep_and_patch_manifests() {
        let workspace = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\n[patch.crates-io]\npatched = { path = \"patches/patched\" }\n",
        )
        .unwrap();
        let app = RustSelectedManifestMount::from_source(
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\next = { path = \"../../outside/ext_dep\" }\npatched = \"1.0\"\n",
        )
        .unwrap();
        let other = RustSelectedManifestMount::from_source(
            "crates/other/Cargo.toml",
            "[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let manifests = BTreeMap::from([
            (workspace.relative_path.clone(), workspace),
            (app.relative_path.clone(), app.clone()),
            (other.relative_path.clone(), other.clone()),
        ]);
        let config = crate::cargo_config::RustCargoConfiguration::default();

        // 1. Omitted path-dependency directory outside workspace members affects `app` only.
        let dep_dir_omission = vec![(
            "outside/ext_dep".to_owned(),
            "omission: UnreadableSymlink".to_owned(),
        )];
        let affected = rust_listing_failures_affect_cargo(&manifests, &config, &dep_dir_omission);
        assert!(affected[&app.relative_path]);
        assert!(!affected[&other.relative_path]);

        // 2. Omitted path-dependency manifest file affects `app` only.
        let dep_manifest_omission = vec![(
            "outside/ext_dep/Cargo.toml".to_owned(),
            "omission: Symlink".to_owned(),
        )];
        let affected =
            rust_listing_failures_affect_cargo(&manifests, &config, &dep_manifest_omission);
        assert!(affected[&app.relative_path]);
        assert!(!affected[&other.relative_path]);

        // 3. Omitted [patch] directory outside workspace members affects `app` only.
        let patch_omission = vec![(
            "patches/patched".to_owned(),
            "omission: UnreadableSymlink".to_owned(),
        )];
        let affected = rust_listing_failures_affect_cargo(&manifests, &config, &patch_omission);
        assert!(affected[&app.relative_path]);
        assert!(!affected[&other.relative_path]);

        // 4. Present path dependency with omitted src/lib.rs affects `app` only.
        let mut manifests_with_ext = manifests.clone();
        let ext = RustSelectedManifestMount::from_source(
            "outside/ext_dep/Cargo.toml",
            "[package]\nname = \"ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        manifests_with_ext.insert(ext.relative_path.clone(), ext);
        let dep_src_omission = vec![(
            "outside/ext_dep/src/lib.rs".to_owned(),
            "omission: NotSupplied".to_owned(),
        )];
        let affected =
            rust_listing_failures_affect_cargo(&manifests_with_ext, &config, &dep_src_omission);
        assert!(affected[&app.relative_path]);
        assert!(!affected[&other.relative_path]);

        // 5. Global omission fails closed for all manifests.
        let global_omission = vec![(String::new(), "omission: Unknown".to_owned())];
        let affected = rust_listing_failures_affect_cargo(&manifests, &config, &global_omission);
        assert!(affected[&app.relative_path]);
        assert!(affected[&other.relative_path]);
    }

    #[test]
    fn manifest_partial_scope_covers_matching_workspaces_and_undecidable_ancestors() {
        let root = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/app\"]\n",
        )
        .unwrap();
        let app = RustSelectedManifestMount::from_source(
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let fixture = RustSelectedManifestMount::from_source(
            "tests/fixtures/broken/Cargo.toml",
            "[package]\nname = \"broken\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let mut manifests = BTreeMap::new();
        manifests.insert(root.relative_path.clone(), root);
        manifests.insert(app.relative_path.clone(), app);
        manifests.insert(fixture.relative_path.clone(), fixture.clone());
        let failed = BTreeSet::new();

        // Standalone fixture outside root workspace members stays local.
        assert_eq!(
            rust_manifest_partial_scope(
                Some(&fixture.relative_path),
                Path::new("tests/fixtures/broken/src/lib.rs"),
                &manifests,
                &failed,
                &super::super::target_discovery::cargo_manifest_documents(&manifests),
            ),
            ManifestPartialScope::Directory("tests/fixtures/broken".into())
        );

        // A workspace matching the fixture via glob poisons that workspace dir.
        let ws = RustSelectedManifestMount::from_source(
            "tests/Cargo.toml",
            "[workspace]\nmembers = [\"fixtures/*\"]\n",
        )
        .unwrap();
        let mut with_ws = manifests.clone();
        with_ws.insert(ws.relative_path.clone(), ws);
        assert_eq!(
            rust_manifest_partial_scope(
                Some(&fixture.relative_path),
                Path::new("tests/fixtures/broken/src/lib.rs"),
                &with_ws,
                &failed,
                &super::super::target_discovery::cargo_manifest_documents(&with_ws),
            ),
            ManifestPartialScope::Directory("tests".into())
        );

        // Excluded from that workspace: stays local.
        let ws_excl = RustSelectedManifestMount::from_source(
            "tests/Cargo.toml",
            "[workspace]\nmembers = [\"fixtures/*\"]\nexclude = [\"fixtures/broken\"]\n",
        )
        .unwrap();
        let mut with_excl = manifests.clone();
        with_excl.insert(ws_excl.relative_path.clone(), ws_excl);
        assert_eq!(
            rust_manifest_partial_scope(
                Some(&fixture.relative_path),
                Path::new("tests/fixtures/broken/src/lib.rs"),
                &with_excl,
                &failed,
                &super::super::target_discovery::cargo_manifest_documents(&with_excl),
            ),
            ManifestPartialScope::Directory("tests/fixtures/broken".into())
        );

        // Undecidable ancestor manifest (failed Cargo.toml) poisons that ancestor.
        let mut with_failed = failed.clone();
        with_failed.insert(PathBuf::from("tests/Cargo.toml"));
        assert_eq!(
            rust_manifest_partial_scope(
                Some(&fixture.relative_path),
                Path::new("tests/fixtures/broken/src/lib.rs"),
                &manifests,
                &with_failed,
                &super::super::target_discovery::cargo_manifest_documents(&manifests),
            ),
            ManifestPartialScope::Directory("tests".into())
        );

        // Undecidable ancestor manifest (non-string workspace.members) poisons that ancestor.
        let ws_bad = RustSelectedManifestMount::from_source(
            "tests/Cargo.toml",
            "[workspace]\nmembers = [123]\n",
        )
        .unwrap();
        let mut with_bad = manifests.clone();
        with_bad.insert(ws_bad.relative_path.clone(), ws_bad);
        assert_eq!(
            rust_manifest_partial_scope(
                Some(&fixture.relative_path),
                Path::new("tests/fixtures/broken/src/lib.rs"),
                &with_bad,
                &failed,
                &super::super::target_discovery::cargo_manifest_documents(&with_bad),
            ),
            ManifestPartialScope::Directory("tests".into())
        );

        // Non-ancestor workspace claiming the fixture via `../` escalates to Global.
        let sibling_ws = RustSelectedManifestMount::from_source(
            "other/Cargo.toml",
            "[workspace]\nmembers = [\"../tests/fixtures/broken\"]\n",
        )
        .unwrap();
        let mut with_sibling = manifests.clone();
        with_sibling.insert(sibling_ws.relative_path.clone(), sibling_ws);
        assert_eq!(
            rust_manifest_partial_scope(
                Some(&fixture.relative_path),
                Path::new("tests/fixtures/broken/src/lib.rs"),
                &with_sibling,
                &failed,
                &super::super::target_discovery::cargo_manifest_documents(&with_sibling),
            ),
            ManifestPartialScope::Global
        );

        // Repo-root workspace member escalates to Global.
        assert_eq!(
            rust_manifest_partial_scope(
                Some(Path::new("crates/app/Cargo.toml")),
                Path::new("crates/app/src/lib.rs"),
                &manifests,
                &failed,
                &super::super::target_discovery::cargo_manifest_documents(&manifests),
            ),
            ManifestPartialScope::Global
        );
    }
}
