use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use super::{
    ExplicitTargetIdentities, RustCallerTargetKind, RustSelectedBuildOutcome,
    RustSelectedContextWork, RustSelectedManifestMount, TargetCandidateRoot,
    effective_cargo_edition, normalize_selected_path, resolve_target_candidate_root,
};
use crate::cargo_routes::{cargo_dependency_tables_with_kind, cargo_workspace_exclude_covers};

pub fn cargo_manifest_documents(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
) -> super::CargoHashMap<PathBuf, crate::cargo_manifest::RustCargoManifestDocument> {
    manifests
        .values()
        .map(|m| {
            (
                m.relative_path
                    .parent()
                    .expect("manifest directory")
                    .to_path_buf(),
                m.document.clone(),
            )
        })
        .collect()
}

/// Check every root and workspace entry against the exact selected listing.
/// Cargo workspace membership and target rules:
/// https://doc.rust-lang.org/cargo/reference/workspaces.html
/// https://doc.rust-lang.org/cargo/reference/cargo-targets.html
pub(super) fn target_discovery_reasons(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<&Path>,
    configuration: &crate::cargo_config::RustCargoConfiguration,
    cargo_manifests: &super::CargoHashMap<
        PathBuf,
        crate::cargo_manifest::RustCargoManifestDocument,
    >,
) -> BTreeMap<PathBuf, BTreeSet<String>> {
    let mut reasons = BTreeMap::<PathBuf, BTreeSet<String>>::new();
    for manifest in manifests.values() {
        let path = &manifest.relative_path;
        let directory = path.parent().unwrap_or(Path::new(""));
        if !super::broad_discovery::manifest_schema_and_edition_supported(
            manifest,
            manifests,
            cargo_manifests,
        ) {
            reasons.entry(path.clone()).or_default().insert(format!(
                "{}: unsupported Cargo target settings or unresolved workspace edition",
                path.display()
            ));
        }
        if let Some(workspace) = manifest.document.get("workspace") {
            for key in ["members", "exclude", "default-members"] {
                if let Some(value) = workspace.get(key) {
                    if let Some(entries) = value.as_array() {
                        for (index, entry) in entries.iter().enumerate() {
                            let invalid = match entry.as_str() {
                                None => true,
                                Some(pattern) if key != "exclude" => {
                                    glob::Pattern::new(pattern).is_err()
                                }
                                Some(_) => false,
                            };
                            if invalid {
                                reasons.entry(path.clone()).or_default().insert(format!(
                                    "{}: workspace.{key}[{index}] is invalid: {entry}",
                                    path.display()
                                ));
                            }
                        }
                    } else {
                        reasons.entry(path.clone()).or_default().insert(format!(
                            "{}: workspace.{key} is not an array",
                            path.display()
                        ));
                    }
                }
            }
            // Cargo requires every members entry to resolve to a manifest,
            // including globs with zero matches (Cargo metadata rejects them).
            for member in &manifest.facts.workspace_members {
                let Some(_) = normalize_selected_path(directory, member) else {
                    reasons.entry(path.clone()).or_default().insert(format!(
                        "{}: workspace.members {} escapes workspace",
                        path.display(),
                        member.display()
                    ));
                    continue;
                };
                if !manifests.keys().any(|candidate| {
                    candidate.parent().is_some_and(|parent| {
                        super::crate_inventory::workspace_member_pattern_matches(
                            directory, member, parent,
                        )
                    })
                }) {
                    reasons.entry(path.clone()).or_default().insert(format!(
                        "{}: workspace.members {} is absent from selected manifests",
                        path.display(),
                        member.display()
                    ));
                }
            }
        }
        let Some(package) = &manifest.facts.package else {
            continue;
        };
        for gap in &package.target_configuration_gaps {
            reasons
                .entry(path.clone())
                .or_default()
                .insert(format!("{}: {gap}", path.display()));
        }
        if manifest
            .document
            .get("package")
            .and_then(|table| table.get("workspace"))
            .is_some_and(|value| value.as_str().is_none())
        {
            reasons
                .entry(path.clone())
                .or_default()
                .insert(format!("{}: package.workspace is invalid", path.display()));
        }
        if let Some(pointer) = package.workspace_path.as_deref() {
            let workspace = normalize_selected_path(directory, pointer)
                .and_then(|root| manifests.get(&root.join("Cargo.toml")));
            if workspace.is_none_or(|root| !root.facts.is_workspace) {
                reasons.entry(path.clone()).or_default().insert(format!(
                    "{}: package.workspace {} has no selected workspace manifest",
                    path.display(),
                    pointer.display()
                ));
            }
        }
        let mut check = |candidate: &Path, required: bool| {
            let target = normalize_selected_path(directory, candidate);
            let reason = if target
                .as_ref()
                .is_none_or(|target| !target.starts_with(directory))
            {
                // Discovery returns a typed unavailable target for this case.
                // It is not a failure of the package's other healthy targets.
                None
            } else if required
                && target
                    .as_ref()
                    .is_some_and(|target| !sources.contains(target.as_path()))
            {
                Some(format!(
                    "{}: target path {} is absent from selected sources",
                    path.display(),
                    candidate.display()
                ))
            } else {
                None
            };
            if let Some(reason) = reason {
                reasons
                    .entry(path.clone())
                    .or_default()
                    .insert(reason.clone());
                // The target's owning package retains this discovery reason.
                // Other packages consume intentional target availability only
                // when the question ranges over workspace members (#13410).
            }
        };
        if super::cargo_library_target_enabled(package) {
            check(
                &package.library_path,
                package.automatic_targets.library_explicit,
            );
        }
        for target in &package.explicit_targets {
            let present = target.candidate_paths.iter().any(|candidate| {
                normalize_selected_path(directory, candidate)
                    .is_some_and(|path| sources.contains(path.as_path()))
            });
            for (index, candidate) in target.candidate_paths.iter().enumerate() {
                check(candidate, !present && index == 0);
            }
        }
        if let Some(build) = package.build_script.as_deref() {
            check(
                build,
                manifest
                    .document
                    .get("package")
                    .and_then(|p| p.get("build"))
                    .is_some(),
            );
        }
    }
    // Only real members can introduce implicit members. An unrelated fixture
    // below a workspace is not itself a workspace-discovery input.
    let members = super::crate_inventory::workspace_member_manifests(
        manifests,
        cargo_manifests,
        configuration,
    );
    for member in manifests.values().filter(|m| m.facts.package.is_some()) {
        let member_dir = member.relative_path.parent().expect("manifest directory");
        for (_, _, table) in cargo_dependency_tables_with_kind(&member.document) {
            for (name, value) in table {
                let Some(target) = crate::cargo_routes::cargo_dependency_directory_with(
                    Path::new(""),
                    member_dir,
                    &member.document,
                    name,
                    value,
                    cargo_manifests,
                    configuration,
                    &mut normalize_selected_path,
                ) else {
                    continue;
                };
                if manifests.contains_key(&target.join("Cargo.toml")) {
                    continue;
                }
                let reason = format!(
                    "{}: path dependency {name} at {} is absent from selected manifests",
                    member.relative_path.display(),
                    target.display()
                );
                // A dependency gap always concerns its declaring package. Only
                // actual membership can make it a workspace-discovery gap too.
                reasons
                    .entry(member.relative_path.clone())
                    .or_default()
                    .insert(reason.clone());
                for (root_dir, member_paths) in &members {
                    if !member_paths.contains(&member.relative_path) {
                        continue;
                    }
                    let root = &manifests[&root_dir.join("Cargo.toml")];
                    let Ok(relative) = target.strip_prefix(root_dir) else {
                        continue;
                    };
                    if root
                        .facts
                        .workspace_excludes
                        .iter()
                        .any(|exclude| cargo_workspace_exclude_covers(exclude, relative))
                    {
                        continue;
                    }
                    reasons
                        .entry(root.relative_path.clone())
                        .or_default()
                        .insert(reason.clone());
                }
            }
        }
    }
    reasons
}

/// Record Cargo-rejected target declarations for every package: duplicate
/// exact names of one kind (explicit or inferred) and a pathless explicit
/// target whose several inferred candidates are all present, which Cargo
/// refuses because it cannot choose the root.
///
/// `target_candidates` is the depth-bounded per-directory source grouping
/// profile discovery already built, so the inferred-name scan costs
/// automatic-target candidates rather than every module file below each
/// package. Its entries are selected source paths, stripped here to
/// package-relative roots; they are not explicit declarations, so candidate
/// resolution does not apply to them. Suppression still goes through
/// `enabled_inferred_cargo_target`, which applies Cargo's lexical rule.
/// Explicit candidates are resolved with `resolve_target_candidate_root`, the
/// same computation discovery uses. `progress` is called per visited candidate
/// and per manifest; `None` means the caller stopped.
pub(super) fn invalid_cargo_target_gaps(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    sources: &BTreeSet<&Path>,
    target_candidates: &HashMap<&Path, Vec<&Path>>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Option<BTreeMap<PathBuf, BTreeSet<String>>> {
    let mut reasons = BTreeMap::<PathBuf, BTreeSet<String>>::new();
    for manifest in manifests.values() {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return None;
        }
        let Some(package) = &manifest.facts.package else {
            continue;
        };
        let edition = match effective_cargo_edition(&manifest.relative_path, manifests, progress) {
            Ok(RustSelectedBuildOutcome::Ready(edition)) => edition,
            Ok(RustSelectedBuildOutcome::Stopped) => return None,
            // An unsupported edition is already a target-discovery reason.
            Err(_) => continue,
        };
        let directory = manifest.relative_path.parent().unwrap_or(Path::new(""));
        let explicit_targets = ExplicitTargetIdentities::new(package);
        let mut counts = BTreeMap::<(RustCallerTargetKind, String), usize>::new();
        for target in &package.explicit_targets {
            *counts
                .entry((target.kind, target.name.clone()))
                .or_default() += 1;
            // A pathless declaration carries every inferred candidate path.
            // Cargo refuses it when more than one candidate exists, so report
            // the ambiguous root while both roots still analyze.
            let present = target
                .candidate_paths
                .iter()
                .filter(|candidate| {
                    matches!(
                        resolve_target_candidate_root(directory, candidate),
                        TargetCandidateRoot::Available { workspace_root, .. }
                            if sources.contains(workspace_root.as_path())
                    )
                })
                .count();
            if present > 1 {
                reasons
                    .entry(manifest.relative_path.clone())
                    .or_default()
                    .insert(format!(
                        "{}: ambiguous root for {} target `{}`; Cargo rejects this manifest",
                        manifest.relative_path.display(),
                        target_kind_label(target.kind),
                        target.name,
                    ));
            }
        }
        let candidates = target_candidates
            .get(directory)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for &source in candidates {
            if !progress(RustSelectedContextWork::ScopeNode) {
                return None;
            }
            let relative = source
                .strip_prefix(directory)
                .expect("grouped candidates sit below their package directory");
            let Some((cargo_kind, name)) =
                super::enabled_inferred_cargo_target(package, &explicit_targets, edition, relative)
            else {
                continue;
            };
            *counts
                .entry((super::automatic_caller_target_kind(cargo_kind), name))
                .or_default() += 1;
        }
        for ((kind, name), count) in counts {
            if count > 1 {
                reasons
                    .entry(manifest.relative_path.clone())
                    .or_default()
                    .insert(format!(
                        "{}: duplicate {} target name `{name}`; Cargo rejects this manifest",
                        manifest.relative_path.display(),
                        target_kind_label(kind),
                    ));
            }
        }
    }
    Some(reasons)
}

fn target_kind_label(kind: RustCallerTargetKind) -> &'static str {
    match kind {
        RustCallerTargetKind::Library => "lib",
        RustCallerTargetKind::Binary => "bin",
        RustCallerTargetKind::Example => "example",
        RustCallerTargetKind::Test => "test",
        RustCallerTargetKind::Bench => "bench",
        RustCallerTargetKind::Build => "build",
        RustCallerTargetKind::Detached => "detached",
    }
}
