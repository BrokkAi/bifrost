//! Cargo-only preparation for persisted crate derivation. All state is request-local.
use super::*;
use crate::cargo_config::RustCargoLocalPatchCandidates;
use crate::cargo_routes::cargo_selected_workspace_directory;
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct RustCrateDependency {
    pub extern_name: String,
    /// Inventory evidence that the effective name is not proven.
    pub extern_name_gap: Option<RustExternNameGapReason>,
    /// The Cargo dependency key in the owner manifest, retained so the unit
    /// extern-name certificate can pair the resolved edge with its declared
    /// rename/optional/feature facts.
    pub key: String,
    pub kind: RustCargoDependencyKind,
    /// The declaration's target predicate, so two mutually exclusive tables
    /// reusing a key pair with their own resolved edge.
    pub target_predicate: Option<String>,
    pub manifest_path: Option<PathBuf>,
}

/// A local dev edge omitted to keep the target graph acyclic. This affects
/// only test-cfg lookups that need this extern name, never target completeness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDependencyCycleEdgeDropped {
    pub from_manifest: PathBuf,
    pub to_manifest: PathBuf,
    pub extern_name: String,
}

/// Discovery's independent feature output for one directly consumed package.
#[derive(Clone, Debug)]
pub struct RustFeatureActivation {
    pub manifest_path: PathBuf,
    pub features: BTreeSet<String>,
    pub complete: bool,
}

#[derive(Clone, Debug)]
pub struct RustCrateTarget {
    pub manifest_path: PathBuf,
    /// Workspace-relative when normalized_root is available; otherwise the declared unavailable path.
    pub root_path: PathBuf,
    pub root_unavailable: Option<RustUnavailableTargetRoot>,
    pub kind: RustCallerTargetKind,
    /// Cargo's exact target name: the declared name for an explicit target,
    /// the file stem, directory, or package name for an inferred one.
    pub target_name: String,
    /// The crate name rustc sees: `target_name` with `-` mapped to `_`. It is
    /// payload, not identity; two Cargo targets can share it.
    pub name: String,
    pub edition: RustCargoEdition,
    pub cfg_atoms: BTreeSet<String>,
    pub features: BTreeSet<String>,
    /// Whether discovery established the feature activation independently of target inventory.
    pub features_complete: bool,
    pub feature_projection: Vec<RustFeatureActivation>,
    pub configuration_directory: PathBuf,
    /// The build `cfg_atoms` describes, from the same host-or-target choice.
    pub compile: crate::cargo_config::RustCompileContext,
    pub dependencies: Vec<RustCrateDependency>,
    pub dropped_dev_dependencies: Vec<DevDependencyCycleEdgeDropped>,
    pub inventory_complete: bool,
    pub inventory_error: Option<String>,
    /// Whether the Cargo configuration that builds this target can supply an
    /// extern-prelude root that no dependency row names: a rustflags
    /// `--extern`, or an incompletely acquired configuration
    /// (`RustCargoConfiguration::has_extern_flags`), in the crate's own Cargo
    /// workspace or in any selected one that builds it. While set, Drop and Copy
    /// absence certify no standard macro, qualified or bare (#14451).
    pub extern_prelude_open: bool,
}

/// Reuse Cargo's target discovery over an exact path inventory, without loading
/// any source usage facts or compiling a selected resolution context.
///
/// `configuration` is the workspace's Cargo configuration files. Each target
/// takes the cfg set and patches of the levels its Cargo workspace root reads.
/// Placement describes one fixed build per workspace: `cargo tree --workspace`
/// with all member features and every target kind (including tests, examples
/// and benches). `default-members` does not narrow it. Normal and development
/// requests unify; resolver-2 host build/proc-macro requests resolve separately.
/// The target platform is Cargo configuration's `build.target` when it is set
/// and the host otherwise; build scripts and proc-macros always use the host.
/// Missing manifests or differing host/target feature sets leave placement
/// incomplete rather than choosing a feature configuration.
pub fn rust_crate_targets(
    paths: impl IntoIterator<Item = (PathBuf, Oid)>,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
) -> Result<Vec<RustCrateTarget>, String> {
    discover_rust_crate_targets(
        paths,
        manifests,
        configuration,
        None,
        &mut || Ok(()),
        #[cfg(any(test, feature = "test-support"))]
        false,
    )
}

/// Inventory using the failure view already computed for this selected set.
pub fn rust_crate_targets_with_workspace_failures(
    paths: impl IntoIterator<Item = (PathBuf, Oid)>,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
    failures: &RustSelectedWorkspaceFailures,
) -> Result<Vec<RustCrateTarget>, String> {
    rust_crate_targets_with_workspace_failures_and_check(
        paths,
        manifests,
        configuration,
        failures,
        &mut || Ok(()),
    )
}

/// Cancellable inventory using the failure view of this selected input.
pub fn rust_crate_targets_with_workspace_failures_and_check(
    paths: impl IntoIterator<Item = (PathBuf, Oid)>,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
    failures: &RustSelectedWorkspaceFailures,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<Vec<RustCrateTarget>, String> {
    discover_rust_crate_targets(
        paths,
        manifests,
        configuration,
        Some(failures),
        check,
        #[cfg(any(test, feature = "test-support"))]
        false,
    )
}

/// Reproduce the dependency discovery rules before #10953 for warm-upgrade fixtures.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_crate_targets_with_legacy_dependencies(
    paths: impl IntoIterator<Item = (PathBuf, Oid)>,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
) -> Result<Vec<RustCrateTarget>, String> {
    rust_crate_targets_with_legacy_dependencies_and_check(
        paths,
        manifests,
        configuration,
        &mut || Ok(()),
    )
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_crate_targets_with_legacy_dependencies_and_check(
    paths: impl IntoIterator<Item = (PathBuf, Oid)>,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<Vec<RustCrateTarget>, String> {
    discover_rust_crate_targets(paths, manifests, configuration, None, check, true)
}

fn discover_rust_crate_targets(
    paths: impl IntoIterator<Item = (PathBuf, Oid)>,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
    known_failures: Option<&RustSelectedWorkspaceFailures>,
    check: &mut impl FnMut() -> Result<(), String>,
    #[cfg(any(test, feature = "test-support"))] legacy_dependencies: bool,
) -> Result<Vec<RustCrateTarget>, String> {
    check()?;
    let mut stopped = None;
    let input = prepare_rust_selected_topology_input_with_progress(
        paths.into_iter().map(
            |(relative_path, content_oid)| RustSelectedTopologySourceMount {
                relative_path,
                content_oid,
                facts: RustUsageFacts::default(),
            },
        ),
        manifests,
        &mut |_| match check() {
            Ok(()) => true,
            Err(error) => {
                stopped = Some(error);
                false
            }
        },
    )?;
    let RustSelectedBuildOutcome::Ready(input) = input else {
        return Err(stopped.unwrap_or_else(|| "selected topology preparation stopped".into()));
    };
    let cargo_manifests = super::target_discovery::cargo_manifest_documents(&input.manifests);
    let computed_failures;
    let failures = if let Some(failures) = known_failures {
        failures
    } else if input.manifests.values().any(has_inherited_dependency) {
        let (roots, _) = workspace_seed_members_with_check(
            Path::new(""),
            &input.manifests,
            &cargo_manifests,
            check,
        )?;
        computed_failures = workspace_failures_from_inputs(
            Path::new(""),
            &input.manifests,
            &cargo_manifests,
            &roots,
            configuration,
            &BTreeSet::new(),
            check,
        )?;
        &computed_failures
    } else {
        computed_failures = RustSelectedWorkspaceFailures::default();
        &computed_failures
    };
    let mut stopped = None;
    let inventory = rust_selected_workspace_profiles_from_prepared_with_progress(
        &input,
        &mut |_| match check() {
            Ok(()) => true,
            Err(error) => {
                stopped = Some(error);
                false
            }
        },
    )?;
    let RustSelectedBuildOutcome::Ready(inventory) = inventory else {
        return Err(stopped.unwrap_or_else(|| "selected profile discovery stopped".into()));
    };
    let source_paths = input.sources.keys().cloned().collect();
    // Share the directory index with feature placement and all context folds.
    let discovery_complete = super::broad_discovery::manifest_discovery_completeness_with_check(
        &input.manifests,
        &source_paths,
        configuration,
        &cargo_manifests,
        check,
    )?;
    let validate_contexts = !failures.failed_roots().is_empty()
        || input.manifests.values().any(has_inherited_dependency);
    let root_members = workspace_member_manifests_with_check(
        &input.manifests,
        &cargo_manifests,
        configuration,
        check,
    )?;
    let mut root_failures = BTreeMap::new();
    if validate_contexts {
        for (root, members) in &root_members {
            let status = validate_feature_root(
                root,
                members,
                &input.manifests,
                &cargo_manifests,
                configuration,
                failures,
                check,
            )?;
            root_failures.insert(root.clone(), status);
        }
    }
    let features = fixed_build_features_for_root_with_check(
        &input.manifests,
        &cargo_manifests,
        configuration,
        None,
        None,
        Some(&root_members),
        Some(&root_failures),
        check,
    )?;
    let extern_prelude_open = extern_prelude_open_manifests(
        &root_members,
        &input.manifests,
        &cargo_manifests,
        configuration,
        failures,
        check,
    )?;
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    let explicit_targets = input
        .manifests
        .iter()
        .filter_map(|(path, manifest)| {
            manifest
                .facts
                .package
                .as_ref()
                .map(|package| (path.clone(), ExplicitTargetIdentities::new(package)))
        })
        .collect::<BTreeMap<_, _>>();
    let library_manifests: HashSet<_> = inventory
        .profiles
        .iter()
        .filter(|profile| profile.target_kind == RustCallerTargetKind::Library)
        .map(|profile| profile.manifest_path.clone())
        .chain(
            inventory
                .unavailable_roots
                .iter()
                .filter(|root| root.target_kind == RustCallerTargetKind::Library)
                .map(|root| root.manifest_path.clone()),
        )
        .collect();
    let unavailable = inventory.unavailable_roots;
    let profiles = inventory
        .profiles
        .into_vec()
        .into_iter()
        .map(|profile| (profile, None));
    let rejected = unavailable.into_iter().map(|gap| {
        let profile = default_workspace_profile(
            &gap.manifest_path,
            gap.target_kind,
            gap.declared_root.clone(),
            false,
        );
        (profile, Some(gap))
    });
    for (profile, root_unavailable) in profiles.chain(rejected) {
        check()?;
        let workspace_error = if validate_contexts {
            workspace_failure_for_context(
                &profile.manifest_path,
                &input.manifests,
                &cargo_manifests,
                &root_members,
                configuration,
                failures,
                &mut root_failures,
                check,
            )?
        } else {
            None
        };
        let workspace_error = workspace_error.as_deref();
        let manifest = &input.manifests[&profile.manifest_path];
        let package = manifest
            .facts
            .package
            .as_ref()
            .expect("target owns a package");
        let kind = profile.target_kind;
        let manifest_directory = profile.manifest_path.parent().unwrap_or(Path::new(""));
        let root_path = root_unavailable.as_ref().map_or_else(
            || {
                normalize_selected_path(manifest_directory, &profile.target_root)
                    .expect("enumerated target is in workspace")
            },
            |gap| {
                gap.normalized_root
                    .clone()
                    .unwrap_or_else(|| gap.declared_root.clone())
            },
        );
        let RustSelectedBuildOutcome::Ready(edition) =
            effective_cargo_edition(&profile.manifest_path, &input.manifests, &mut |_| true)?
        else {
            unreachable!()
        };
        // One Cargo target per (manifest, kind, exact name, root). The same
        // tuple is the persisted crate key, so this set proves key uniqueness
        // for every input, including manifests Cargo rejects.
        let target_names = cargo_target_names_for_root(
            package,
            &explicit_targets[&profile.manifest_path],
            edition,
            kind,
            manifest_directory,
            &profile.target_root,
            root_unavailable.as_ref(),
        )
        .into_iter()
        .filter(|target_name| {
            seen.insert((
                profile.manifest_path.clone(),
                kind,
                target_name.clone(),
                root_path.clone(),
            ))
        })
        .collect::<Vec<_>>();
        if target_names.is_empty() {
            continue;
        }
        let mut dependencies = configuration_dependencies(
            &profile.manifest_path,
            kind,
            &input.manifests,
            &cargo_manifests,
            configuration,
            None,
            &mut Vec::new(),
            #[cfg(any(test, feature = "test-support"))]
            legacy_dependencies,
        );
        if has_same_package_library_dependency(kind, package)
            && library_manifests.contains(&profile.manifest_path)
        {
            dependencies.push(RustCrateDependency {
                extern_name: package.library_name.clone(),
                extern_name_gap: None,
                key: package.package_name.clone(),
                kind: RustCargoDependencyKind::Normal,
                target_predicate: None,
                manifest_path: Some(profile.manifest_path.clone()),
            });
        }
        if workspace_error.is_some() {
            dependencies.clear();
        }
        dependencies.sort_by(|left, right| {
            (&left.extern_name, left.kind).cmp(&(&right.extern_name, right.kind))
        });
        let conflicts: BTreeSet<_> = dependencies
            .windows(2)
            .filter(|pair| {
                pair[0].extern_name == pair[1].extern_name
                    && pair[0].manifest_path != pair[1].manifest_path
            })
            .map(|pair| pair[0].extern_name.clone())
            .collect();
        dependencies.retain(|dependency| !conflicts.contains(&dependency.extern_name));
        // Rows are keyed by extern name. Normal sorts before development and
        // already grants every non-build target that can use the dev route.
        dependencies.dedup_by(|left, right| left.extern_name == right.extern_name);
        let configuration_result = configuration_atoms(
            &profile.manifest_path,
            kind,
            &input.manifests,
            &cargo_manifests,
            configuration,
            &features[&profile.manifest_path],
            None,
        );
        let (mut cfg_atoms, configuration_directory, mut compile, owner_unavailable) =
            match configuration_result {
                Ok((atoms, directory, compile)) => (atoms, directory, compile, false),
                Err(error) => {
                    // A contained path is an acquisition witness. A malformed
                    // non-string pointer has none, so retain the package's
                    // location only to identify this partial item. Neither
                    // location authorizes reading configuration.
                    let directory = cargo_workspace_manifest_directory(
                        Path::new(""),
                        manifest_directory,
                        &manifest.document,
                        &cargo_manifests,
                    )
                    .or_else(|| {
                        manifest
                            .document
                            .get("package")
                            .and_then(|package| package.get("workspace"))
                            .filter(|pointer| !pointer.is_str())
                            .map(|_| manifest_directory.to_path_buf())
                    })
                    .ok_or(error)?;
                    let unknown = RustCargoConfiguration::unknown_acquired();
                    let mut atoms = if kind == RustCallerTargetKind::Build
                        || manifest_feature_platform(&manifest.document) == FeaturePlatform::Host
                    {
                        unknown.host_cfg_atoms(&directory)
                    } else {
                        unknown.cfg_atoms(&directory)
                    };
                    atoms.insert(crate::cfg::INCOMPLETE_FEATURES_ATOM.to_string());
                    (
                        atoms,
                        directory,
                        crate::cargo_config::RustCompileContext::Unavailable,
                        true,
                    )
                }
            };
        if workspace_error.is_some() {
            cfg_atoms.insert(crate::cfg::INCOMPLETE_FEATURES_ATOM.to_string());
            compile = crate::cargo_config::RustCompileContext::Unavailable;
        }
        // Only direct activations belong here. Further effects flow through
        // the direct dependency's consumed summary output, with early cutoff.
        let mut projected_paths = BTreeSet::from([profile.manifest_path.clone()]);
        projected_paths.extend(
            dependencies
                .iter()
                .filter_map(|dependency| dependency.manifest_path.clone()),
        );
        let feature_projection: Vec<RustFeatureActivation> = projected_paths
            .into_iter()
            .map(|path| {
                let activation = &features[&path];
                let complete = activation.complete
                    && !(owner_unavailable && path == profile.manifest_path)
                    && workspace_error.is_none();
                RustFeatureActivation {
                    manifest_path: path,
                    features: activation.enabled.clone(),
                    complete,
                }
            })
            .collect();
        let extern_prelude_open = owner_unavailable
            || workspace_error.is_some()
            || extern_prelude_open.contains(&profile.manifest_path)
            || configuration.has_extern_flags(&configuration_directory);
        let inventory_complete = !owner_unavailable
            && workspace_error.is_none()
            && conflicts.is_empty()
            && discovery_complete[&profile.manifest_path]
            && features[&profile.manifest_path].inventory_complete;
        let inventory_error = if let Some(error) = workspace_error {
            Some(error.to_owned())
        } else if owner_unavailable {
            Some(format!(
                "unavailable Cargo workspace for {:?}",
                profile.manifest_path
            ))
        } else {
            (!conflicts.is_empty())
                .then(|| format!("conflicting target-specific destinations for {conflicts:?}"))
        };
        let activated_features = features[&profile.manifest_path].enabled.clone();
        let features_complete = !owner_unavailable
            && workspace_error.is_none()
            && features[&profile.manifest_path].complete;
        for target_name in target_names {
            targets.push(RustCrateTarget {
                root_path: root_path.clone(),
                root_unavailable: root_unavailable.clone(),
                manifest_path: profile.manifest_path.clone(),
                kind,
                target_name: target_name.clone(),
                name: normalize_crate_name(&target_name),
                edition,
                cfg_atoms: cfg_atoms.clone(),
                features: activated_features.clone(),
                features_complete,
                feature_projection: feature_projection.clone(),
                configuration_directory: configuration_directory.clone(),
                compile: compile.clone(),
                dependencies: dependencies.clone(),
                dropped_dev_dependencies: Vec::new(),
                inventory_error: inventory_error.clone(),
                inventory_complete,
                extern_prelude_open,
            });
        }
    }
    reject_cyclic_dev_dependencies(&mut targets, &input.manifests);
    check()?;
    Ok(targets)
}

impl RustSelectedManifestMount {
    /// Per-package Cargo target overrides are not yet interpreted by this proof.
    pub fn has_unmodeled_target(&self) -> bool {
        self.document().get("package").is_some_and(|package| {
            package.get("forced-target").is_some() || package.get("default-target").is_some()
        })
    }
}

/// A recorded declaration whose effective extern name cannot be proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustExternNameGap {
    pub declaring_manifest: PathBuf,
    pub dependency_key: String,
    pub kind: String,
    pub target_predicate: Option<String>,
    pub reason: RustExternNameGapReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustExternNameGapReason {
    UnrenamedManifestNotSelected,
    EffectiveDependencyUnresolved,
    SelectedManifestHasNoPackage,
    PatchedDependencySelectionUnproven,
    ReachingBuildRootUnmodeled,
}

/// Every Cargo target a selected profile root carries: each explicit target
/// of that kind whose candidate path is the root, and the inferred target when
/// the root is the kind's automatic shape and Cargo does not drop it.
fn cargo_target_names_for_root(
    package: &RustCargoPackageFact,
    explicit_targets: &ExplicitTargetIdentities,
    edition: RustCargoEdition,
    kind: RustCallerTargetKind,
    manifest_directory: &Path,
    target_root: &Path,
    root_unavailable: Option<&RustUnavailableTargetRoot>,
) -> Vec<String> {
    match kind {
        RustCallerTargetKind::Library => return vec![package.library_name.clone()],
        // Cargo's build-script target name; its crate name is the
        // `build_script_build` this inventory has always used.
        RustCallerTargetKind::Build => return vec!["build-script-build".to_owned()],
        RustCallerTargetKind::Detached => {
            unreachable!("crate inventory enumerates Cargo targets")
        }
        RustCallerTargetKind::Binary
        | RustCallerTargetKind::Example
        | RustCallerTargetKind::Test
        | RustCallerTargetKind::Bench => {}
    }
    let mut names = Vec::new();
    for target in &package.explicit_targets {
        if target.kind != kind {
            continue;
        }
        let matches = if root_unavailable.is_some() {
            // An unavailable root keeps the candidate as declared.
            target
                .candidate_paths
                .iter()
                .any(|candidate| candidate == target_root)
        } else {
            // Resolve every candidate exactly as profile discovery does:
            // normalized from the manifest directory, then stripped of it. A
            // lexical `..` can leave the package and come back
            // (`../<package>/tools/cli.rs`), which normalizing from an empty
            // base would reject.
            target.candidate_paths.iter().any(|candidate| {
                matches!(
                    resolve_target_candidate_root(manifest_directory, candidate),
                    TargetCandidateRoot::Available { package_root, .. }
                        if package_root.as_path() == target_root
                )
            })
        };
        if matches {
            names.push(target.name.clone());
        }
    }
    if root_unavailable.is_none()
        && let Some((inferred_kind, inferred)) =
            enabled_inferred_cargo_target(package, explicit_targets, edition, target_root)
        && automatic_caller_target_kind(inferred_kind) == kind
    {
        names.push(inferred);
    }
    names
}

/// Configuration facts for an already selected target. This does not discover targets or read sources.
#[derive(Clone, Debug)]
pub struct RustTargetConfiguration {
    pub standard_root_read_projection: Option<[u8; 32]>,
    pub standard_root_acquisition_complete: bool,
    pub standard_root_rustflags_extern: bool,
    pub standard_root_config_gaps: Option<Vec<crate::cargo_config::RustStandardRootConfigGap>>,
    pub extern_names_complete: bool,
    pub extern_name_gaps: Vec<RustExternNameGap>,
    pub cfg_atoms: BTreeSet<String>,
    pub features: BTreeSet<String>,
    pub enabled_dependencies: BTreeSet<String>,
    pub edition: RustCargoEdition,
    pub extern_names: BTreeSet<String>,
    pub complete: bool,
}

fn reject_cyclic_dev_dependencies(
    targets: &mut [RustCrateTarget],
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
) {
    let libraries: std::collections::HashMap<_, _> = targets
        .iter()
        .enumerate()
        .filter(|(_, target)| target.kind == RustCallerTargetKind::Library)
        .map(|(id, target)| (target.manifest_path.clone(), id))
        .collect();
    let mut edges = vec![Vec::new(); targets.len()];
    let mut development = Vec::new();
    for (owner, target) in targets.iter().enumerate() {
        for (ordinal, dependency) in target.dependencies.iter().enumerate() {
            let Some(to) = dependency
                .manifest_path
                .as_ref()
                .and_then(|path| libraries.get(path))
                .copied()
            else {
                continue;
            };
            if dependency.kind == RustCargoDependencyKind::Development {
                development.push((owner, ordinal, to));
            } else {
                edges[owner].push(to);
            }
        }
    }
    // Cargo package identity, then target identity and extern name, determine
    // which dev edge is retained. Neither discovery nor hash iteration decides.
    development.sort_by(
        |&(left, left_edge, left_to), &(right, right_edge, right_to)| {
            let identity = |id: usize| {
                let target = &targets[id];
                (
                    &target.manifest_path,
                    &manifests[&target.manifest_path]
                        .facts
                        .package
                        .as_ref()
                        .expect("target owns a package")
                        .package_name,
                    &target.name,
                    target.kind,
                    &target.root_path,
                )
            };
            (
                identity(left),
                identity(left_to),
                &targets[left].dependencies[left_edge].extern_name,
            )
                .cmp(&(
                    identity(right),
                    identity(right_to),
                    &targets[right].dependencies[right_edge].extern_name,
                ))
        },
    );
    let mut dropped = HashSet::new();
    for (owner, ordinal, to) in development {
        let mut stack = vec![to];
        let mut seen = HashSet::new();
        let mut cyclic = false;
        while let Some(next) = stack.pop() {
            if next == owner {
                cyclic = true;
                break;
            }
            if seen.insert(next) {
                stack.extend(edges[next].iter().copied());
            }
        }
        if cyclic {
            targets[owner]
                .dropped_dev_dependencies
                .push(DevDependencyCycleEdgeDropped {
                    from_manifest: targets[owner].manifest_path.clone(),
                    to_manifest: targets[to].manifest_path.clone(),
                    extern_name: targets[owner].dependencies[ordinal].extern_name.clone(),
                });
            dropped.insert((owner, ordinal));
        } else {
            edges[owner].push(to);
        }
    }
    for (owner, target) in targets.iter_mut().enumerate() {
        let mut ordinal = 0;
        target.dependencies.retain(|_| {
            let keep = !dropped.contains(&(owner, ordinal));
            ordinal += 1;
            keep
        });
    }
}

/// Resolve the configuration directory with the same workspace rules as the
/// target configuration itself, before selecting its acquired point input.
pub fn rust_target_configuration_directory(
    manifest_path: &Path,
    manifests: &[RustSelectedManifestMount],
) -> Result<PathBuf, String> {
    let manifest = manifests
        .iter()
        .find(|mount| mount.relative_path == manifest_path)
        .ok_or_else(|| format!("missing manifest {manifest_path:?}"))?;
    let documents = manifests
        .iter()
        .map(|m| {
            (
                m.relative_path
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf(),
                m.document.clone(),
            )
        })
        .collect::<CargoHashMap<_, _>>();
    let directory = manifest_path.parent().unwrap_or(Path::new(""));
    cargo_selected_workspace_directory(Path::new(""), directory, &manifest.document, &documents)
        .ok_or_else(|| format!("unavailable Cargo workspace for {manifest_path:?}"))
}

pub fn rust_target_configuration(
    manifest_path: &Path,
    kind: RustCallerTargetKind,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
) -> Result<RustTargetConfiguration, String> {
    let mut workspace = RustTargetConfigurationWorkspace::new(manifests);
    workspace.configuration(manifest_path, kind, configuration, &mut || Ok(()))
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_target_configuration_before_preparation(
    manifest_path: &Path,
    kind: RustCallerTargetKind,
    manifests: Vec<RustSelectedManifestMount>,
    configuration: &RustCargoConfiguration,
) -> Result<RustTargetConfiguration, String> {
    let manifests = manifests
        .into_iter()
        .map(|m| (m.relative_path.clone(), m))
        .collect::<BTreeMap<_, _>>();
    if !manifests.contains_key(manifest_path) {
        return Err(format!("missing manifest {manifest_path:?}"));
    }
    let cargo_manifests = manifests
        .values()
        .map(|m| {
            (
                m.relative_path
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf(),
                m.document.clone(),
            )
        })
        .collect::<CargoHashMap<_, _>>();
    let features = fixed_build_features(&manifests, &cargo_manifests, configuration)?;
    let (cfg_atoms, workspace, _) = configuration_atoms(
        manifest_path,
        kind,
        &manifests,
        &cargo_manifests,
        configuration,
        &features[manifest_path],
        None,
    )?;
    let RustSelectedBuildOutcome::Ready(edition) =
        effective_cargo_edition(manifest_path, &manifests, &mut |_| true)?
    else {
        unreachable!()
    };
    let mut extern_name_gaps = Vec::new();
    let mut extern_names: BTreeSet<_> = configuration_dependencies(
        manifest_path,
        kind,
        &manifests,
        &cargo_manifests,
        configuration,
        None,
        &mut extern_name_gaps,
        #[cfg(any(test, feature = "test-support"))]
        false,
    )
    .into_iter()
    .map(|d| d.extern_name)
    .collect();
    // The parsed package fact owns Cargo's [lib].name / normalized package-name
    // rule, also used above by the membership-proved same-package library edge.
    // Configuration cannot discover src/lib.rs, so every non-library target
    // conservatively treats that name as a potential extern.
    if kind != RustCallerTargetKind::Library {
        let package = manifests[manifest_path]
            .facts
            .package
            .as_ref()
            .ok_or_else(|| format!("target manifest has no package: {manifest_path:?}"))?;
        extern_names.insert(package.library_name.clone());
    }
    let mut standard_root_config_gaps = configuration.standard_root_gaps(&workspace);
    if let Some(gaps) = &mut standard_root_config_gaps
        && manifests[manifest_path].has_unmodeled_target()
    {
        gaps.push(crate::cargo_config::RustStandardRootConfigGap::UnknownTarget);
    }
    if let Some(gaps) = &mut standard_root_config_gaps
        && let Some(workspace_manifest) = cargo_manifests.get(&workspace)
    {
        if workspace_manifest.get("replace").is_some() {
            gaps.push(crate::cargo_config::RustStandardRootConfigGap::Replace);
        }
        if workspace_manifest
            .get("profile")
            .is_some_and(crate::cargo_config::profile_has_rustflags)
        {
            gaps.push(crate::cargo_config::RustStandardRootConfigGap::ProfileRustflags);
        }
    }
    Ok(RustTargetConfiguration {
        standard_root_read_projection: configuration.standard_root_read_projection(),
        standard_root_acquisition_complete: configuration.acquisition_is_complete(&workspace),
        standard_root_rustflags_extern: configuration
            .standard_root_recorded_extern_rustflags(&workspace),
        standard_root_config_gaps,
        extern_names_complete: extern_name_gaps.is_empty(),
        extern_name_gaps,
        cfg_atoms: merge_rust_configuration_atoms(&cfg_atoms, &features[manifest_path].enabled),
        features: features[manifest_path].enabled.clone(),
        enabled_dependencies: features[manifest_path].dependencies.clone(),
        edition,
        extern_names,
        complete: features[manifest_path].inventory_complete,
    })
}

/// Parsed configuration inputs shared only by a single selected read fence.
/// The caller owns selection currency, memory accounting and cancellation.
pub struct RustTargetConfigurationWorkspace {
    project_root: PathBuf,
    manifests: BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: CargoHashMap<PathBuf, RustCargoManifestDocument>,
    root_members: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    root_members_complete: bool,
    features: BTreeMap<PathBuf, brokk_bifrost_core::retention_budget::Accounted<PreparedFeatures>>,
}

/// Workspace failures computed once from one selected manifest set. Keys are
/// workspace directories; affected manifests retain their own diagnostic.
#[derive(Clone, Debug, Default)]
pub struct RustSelectedWorkspaceFailures {
    roots: BTreeMap<PathBuf, String>,
    affected: BTreeMap<PathBuf, String>,
    intrinsic: BTreeMap<PathBuf, String>,
    intrinsic_complete: bool,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for RustSelectedWorkspaceFailures {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::btree_map_slot_bytes;
        std::mem::size_of::<Self>()
            + [&self.roots, &self.affected, &self.intrinsic]
                .into_iter()
                .map(|map| {
                    btree_map_slot_bytes(map)
                        + map
                            .iter()
                            .map(|(path, error)| {
                                allocation_size(path.capacity()) + allocation_size(error.capacity())
                            })
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
}

pub(super) fn has_inherited_dependency(mount: &RustSelectedManifestMount) -> bool {
    mount
        .facts
        .dependencies
        .iter()
        .any(|dependency| dependency.workspace_inherited)
}

fn workspace_claims_package_with_project_root(
    project_root: &Path,
    workspace: &Path,
    facts: &RustCargoManifestFacts,
    directory: &Path,
) -> bool {
    let Ok(relative) = directory.strip_prefix(workspace) else {
        return false;
    };
    !facts.workspace_excludes.iter().any(|excluded| {
        workspace_exclusion_covers(project_root, workspace, excluded, relative, directory)
    })
}

fn workspace_exclusion_covers(
    project_root: &Path,
    workspace: &Path,
    excluded: &Path,
    relative: &Path,
    directory: &Path,
) -> bool {
    if excluded.is_absolute() {
        crate::cargo_routes::cargo_selected_path(project_root, workspace, excluded)
            .is_some_and(|excluded| directory.starts_with(excluded))
    } else {
        crate::cargo_routes::cargo_workspace_exclude_covers(excluded, relative)
    }
}

fn workspace_member_patterns_selected(
    project_root: &Path,
    workspace: &Path,
    facts: &RustCargoManifestFacts,
) -> bool {
    project_root.as_os_str().is_empty()
        || facts.workspace_members.iter().all(|member| {
            crate::cargo_routes::cargo_selected_path(project_root, workspace, member).is_some()
        })
}

fn selected_invocation_owner(
    directory: &Path,
    mount: &RustSelectedManifestMount,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    documents: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    project_root: &Path,
) -> Option<PathBuf> {
    let owner =
        cargo_selected_workspace_directory(project_root, directory, &mount.document, documents)?;
    if directory.starts_with(&owner)
        && manifests
            .get(&owner.join("Cargo.toml"))
            .is_some_and(|root| {
                !workspace_claims_package_with_project_root(
                    project_root,
                    &owner,
                    &root.facts,
                    directory,
                ) && !root.facts.workspace_members.iter().any(|member| {
                    // Cargo's explicitly named member wins over an exclude;
                    // a glob that happens to match does not.
                    member
                        .to_str()
                        .is_some_and(|text| glob::Pattern::escape(text) == text)
                        && crate::cargo_routes::cargo_selected_path(project_root, &owner, member)
                            .as_deref()
                            == Some(directory)
                })
            })
    {
        Some(directory.to_path_buf())
    } else {
        Some(owner)
    }
}

impl RustSelectedWorkspaceFailures {
    pub fn failed_roots(&self) -> &BTreeMap<PathBuf, String> {
        &self.roots
    }

    pub fn affects_manifest(&self, path: &Path) -> bool {
        self.error_for_manifest(path).is_some()
    }

    /// A manifest's own rejected declaration or required rejected owner.
    /// Unlike invocation failure, this applies when reached by another build.
    pub fn intrinsic_error_for_manifest(&self, path: &Path) -> Option<&str> {
        self.intrinsic.get(path).map(String::as_str)
    }

    pub fn error_for_manifest(&self, path: &Path) -> Option<&str> {
        self.affected
            .get(path)
            .or_else(|| {
                (path.file_name().is_some_and(|name| name == "Cargo.toml"))
                    .then(|| path.parent().and_then(|root| self.roots.get(root)))
                    .flatten()
            })
            .map(String::as_str)
    }
}

struct PreparedFeatures(BTreeMap<PathBuf, BuildFeatures>);

impl brokk_bifrost_core::retention_budget::RetainedBytes for PreparedFeatures {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + self
                .0
                .iter()
                .map(|(path, facts)| {
                    allocation_size(path.capacity())
                        + facts
                            .enabled
                            .iter()
                            .map(|feature| allocation_size(feature.capacity()))
                            .sum::<usize>()
                        + allocation_size(
                            facts.enabled.len()
                                * (std::mem::size_of::<String>()
                                    + 4 * std::mem::size_of::<usize>()),
                        )
                })
                .sum::<usize>()
            + allocation_size(
                self.0.len()
                    * (std::mem::size_of::<PathBuf>()
                        + std::mem::size_of::<BuildFeatures>()
                        + 4 * std::mem::size_of::<usize>()),
            )
    }
}

/// Cacheability is independent of the caller's diagnostic cause class.
#[derive(Debug)]
pub enum ReachingClosureFailure {
    Deterministic(String),
    Transient(String),
    /// This Cargo invocation cannot build because a reached workspace is
    /// invalid. Other independently valid invocations remain usable.
    InvalidWorkspace(String),
    /// Workspace invalidity cannot be decided from this acquisition.
    WorkspaceUncertain(String),
}
impl From<String> for ReachingClosureFailure {
    fn from(value: String) -> Self {
        Self::Transient(value)
    }
}
impl From<&str> for ReachingClosureFailure {
    fn from(value: &str) -> Self {
        Self::Transient(value.to_owned())
    }
}

fn invalid_inherited_member(
    project_root: &Path,
    path: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
) -> Option<(PathBuf, String)> {
    let mount = manifests.get(path)?;
    if !has_inherited_dependency(mount) {
        return None;
    }
    let directory = path.parent().unwrap_or(Path::new(""));
    let owner =
        selected_invocation_owner(directory, mount, manifests, cargo_manifests, project_root)?;
    let workspace = manifests.get(&owner.join("Cargo.toml"));
    let edition = crate::cargo_routes::cargo_package_edition(
        project_root,
        directory,
        &mount.document,
        cargo_manifests,
    );
    for (_, _, table) in cargo_dependency_tables_with_kind(&mount.document) {
        for (name, value) in table {
            if value.get("workspace").and_then(toml::Value::as_bool) != Some(true) {
                continue;
            }
            let entry = workspace
                .and_then(|owner| owner.document.get("workspace"))
                .and_then(|value| value.get("dependencies"))
                .and_then(|value| value.get(name));
            let error = match (entry, edition.as_deref()) {
                (Some(entry), Some(edition)) => {
                    crate::cargo_manifest::validate_inherited_workspace_dependency(
                        name, entry, value, edition,
                    )
                    .err()
                }
                (None, _) => Some(format!("missing inherited dependency {name}")),
                (Some(entry), None) => {
                    // An unproved edition is not itself a manifest error. Only
                    // reject an entry that fails in both edition rule sets.
                    let old = crate::cargo_manifest::validate_inherited_workspace_dependency(
                        name, entry, value, "2021",
                    )
                    .err();
                    let new = crate::cargo_manifest::validate_inherited_workspace_dependency(
                        name, entry, value, "2024",
                    )
                    .err();
                    old.zip(new).map(|(error, _)| error)
                }
            };
            if let Some(error) = error {
                return Some((owner, format!("{}: {error}", path.display())));
            }
        }
    }
    None
}

#[derive(Debug)]
pub(super) enum PatchTraversalError {
    Budget,
    Cancelled(String),
}

/// Candidate patch paths Cargo actually loads for one invocation. Configuration
/// replaces a manifest patch with the same source and key.
pub(super) fn effective_workspace_patch_directories(
    project_root: &Path,
    root: &Path,
    document: &RustCargoManifestDocument,
    configuration: &RustCargoConfiguration,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<RustCargoLocalPatchCandidates, PatchTraversalError> {
    const MAX_PATCH_ITEMS: usize = 1_000_000;
    let mut items = 0usize;
    let mut check_item = || {
        check().map_err(PatchTraversalError::Cancelled)?;
        if items >= MAX_PATCH_ITEMS {
            return Err(PatchTraversalError::Budget);
        }
        items += 1;
        Ok(())
    };
    let index = configuration.patch_index(root, &mut check_item)?;
    let RustCargoLocalPatchCandidates {
        mut directories,
        mut incomplete,
        mut unknown_path_base,
    } = index.local_directories(project_root, &mut check_item)?;
    let manifest_patches = crate::cargo_config::RustCargoManifestPatchIndex::new(
        document.get("patch"),
        &mut check_item,
    )?;
    if manifest_patches.malformed() {
        incomplete.get_or_insert_with(|| "invalid Cargo patch entries".to_owned());
    }
    unknown_path_base |= manifest_patches.unknown_path_base;
    for (key, entries) in manifest_patches.sources() {
        check_item()?;
        let uncertain_selection = index.uncertain(key) || manifest_patches.uncertain(key);
        if uncertain_selection {
            incomplete.get_or_insert_with(|| "unclassified Cargo patch selection".to_owned());
        }
        let Some(entries) = entries.as_table() else {
            incomplete.get_or_insert_with(|| "invalid Cargo patch entries".to_owned());
            continue;
        };
        for (name, entry) in entries {
            check_item()?;
            let Some(table) = entry.as_table() else {
                incomplete.get_or_insert_with(|| "invalid Cargo patch entry".to_owned());
                continue;
            };
            for _ in table.keys() {
                check_item()?;
            }
            if !crate::cargo_config::cargo_dependency_fields_known(entry) {
                incomplete.get_or_insert_with(|| "unclassified Cargo patch entry".to_owned());
            }
            if index.contains(key, name) {
                continue;
            }
            if crate::cargo_routes::cargo_path_table_base_unknown(table) {
                unknown_path_base = true;
                continue;
            }
            if let Some(path) = table.get("path") {
                let Some(path) = path.as_str() else {
                    incomplete.get_or_insert_with(|| "invalid Cargo patch path".to_owned());
                    continue;
                };
                if let Some(path) =
                    crate::cargo_routes::cargo_selected_path(project_root, root, Path::new(path))
                {
                    directories.push((path, uncertain_selection));
                } else {
                    incomplete
                        .get_or_insert_with(|| "Cargo patch path escapes selection".to_owned());
                }
            }
        }
    }
    Ok(RustCargoLocalPatchCandidates {
        directories,
        incomplete,
        unknown_path_base,
    })
}

#[derive(Clone, Debug)]
pub(super) enum RootValidation {
    Valid,
    Invalid(String),
    Uncertain(String),
}

impl RootValidation {
    fn error(&self) -> Option<&str> {
        match self {
            Self::Valid => None,
            Self::Invalid(error) | Self::Uncertain(error) => Some(error),
        }
    }
}

/// Evaluate one already-expanded invocation. Cancellation is propagated even
/// though unrelated reaching failures remain governed by their existing policy.
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_feature_root(
    root: &Path,
    members: &BTreeSet<PathBuf>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    failures: &RustSelectedWorkspaceFailures,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<RootValidation, String> {
    let status = invocation_reach(
        root,
        members,
        manifests,
        cargo_manifests,
        configuration,
        failures,
        &mut |_| true,
        check,
    )?;
    Ok(match status {
        Err(ReachingClosureFailure::InvalidWorkspace(error)) => RootValidation::Invalid(error),
        Err(ReachingClosureFailure::WorkspaceUncertain(error)) => RootValidation::Uncertain(error),
        _ => RootValidation::Valid,
    })
}

/// The manifests one already-expanded invocation builds. The outer error is a
/// stopped `check`; the inner one is why the reach is unknown or invalid.
#[allow(clippy::too_many_arguments)]
fn invocation_reach(
    root: &Path,
    members: &BTreeSet<PathBuf>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    failures: &RustSelectedWorkspaceFailures,
    absent_dependency: &mut impl FnMut(&Path) -> bool,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<Result<BTreeSet<PathBuf>, ReachingClosureFailure>, String> {
    check()?;
    let mut stopped = None;
    let reach = invocation_validation_for_inputs(
        Path::new(""),
        root,
        members,
        manifests,
        cargo_manifests,
        Some(configuration),
        false,
        failures,
        absent_dependency,
        &mut || match check() {
            Ok(()) => Ok(()),
            Err(error) => {
                stopped = Some(error.clone());
                Err(error)
            }
        },
    );
    if let Some(error) = stopped {
        return Err(error);
    }
    check()?;
    Ok(reach)
}

/// Whether Cargo may read dependencies here from a table that discovery does
/// not: its `[project]` package alias or an underscore dependency table.
fn has_unmodeled_dependency_table(manifest: &RustSelectedManifestMount) -> bool {
    let document = &manifest.document;
    let targets = document.get("target").and_then(toml::Value::as_table);
    document.get("project").is_some()
        || ["dev_dependencies", "build_dependencies"]
            .iter()
            .any(|key| {
                document.get(key).is_some()
                    || targets.is_some_and(|targets| {
                        targets.values().any(|scope| scope.get(key).is_some())
                    })
            })
}

/// The packages whose extern prelude a rustflags `--extern` may extend. Cargo
/// passes the invoking workspace's rustflags to every package it builds, path
/// dependencies in other workspaces included (#14969). Cargo started in a member
/// directory also reads that member's configuration, so a root opens its whole
/// reach if its own configuration or any member's may hold the flag. With an
/// explicit `--target`, Cargo leaves host units without the flags; without one
/// it does not, so host units open too. A root Cargo rejects builds nothing.
///
/// A package stays closed only if every build that may pass the flag is known.
/// `root_members` serves feature unification and leaves out some packages, such
/// as excluded ones that build alone and members outside the root's directory.
/// If one of those may pass the flag or join a build that does, every package
/// opens. So does a table that discovery does not model (#16529), a member with
/// no selected manifest, an unknown reach, or a configuration that may redirect
/// dependencies to packages no manifest names.
///
/// The builds considered are the ones that
/// [`RustCargoConfiguration::standard_root_gaps`] models: Cargo started at the
/// workspace root or in a member-package directory, with recorded inputs. A
/// start below a manifest directory is outside that claim, and so is a member
/// that the selection leaves out although its glob has another match. Only the
/// `build` and `target` rustflags are read, not those of a `[profile]` or an
/// `@file` argument (#22915).
fn extern_prelude_open_manifests(
    root_members: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    failures: &RustSelectedWorkspaceFailures,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeSet<PathBuf>, String> {
    let every_manifest = || Ok(manifests.keys().cloned().collect());
    let mut flagged = BTreeSet::new();
    for directory in manifests.keys().filter_map(|path| path.parent()) {
        check()?;
        if configuration.has_extern_flags(directory) {
            if configuration.may_redirect_dependencies(directory) {
                return every_manifest();
            }
            flagged.insert(directory);
        }
    }
    if flagged.is_empty() {
        return Ok(BTreeSet::new());
    }
    let flagged_roots: BTreeMap<&Path, &BTreeSet<PathBuf>> = root_members
        .iter()
        .filter(|(root, members)| {
            members
                .iter()
                .filter_map(|manifest| manifest.parent())
                .chain([root.as_path()])
                .any(|directory| flagged.contains(directory))
        })
        .map(|(root, members)| (root.as_path(), members))
        .collect();
    let indexed: BTreeSet<&PathBuf> = root_members.values().flatten().collect();
    for (path, manifest) in manifests {
        check()?;
        if has_unmodeled_dependency_table(manifest) {
            return every_manifest();
        }
        let directory = path.parent().expect("manifest has a directory");
        if indexed.contains(path) || root_members.contains_key(directory) {
            continue;
        }
        let package = manifest.document.get("package");
        if flagged.contains(directory)
            || package.is_some_and(|package| {
                package.get("workspace").is_some()
                    || directory
                        .ancestors()
                        .any(|ancestor| flagged_roots.contains_key(ancestor))
            })
        {
            return every_manifest();
        }
    }
    let mut open = BTreeSet::new();
    for (root, members) in flagged_roots {
        check()?;
        let Some(manifest) = manifests.get(&root.join("Cargo.toml")) else {
            return every_manifest();
        };
        if manifest.document.get("replace").is_some() {
            return every_manifest();
        }
        for member in &manifest.facts.workspace_members {
            check()?;
            let Some(literal) =
                crate::cargo_routes::cargo_selected_path(Path::new(""), root, member)
            else {
                return every_manifest();
            };
            if manifests.contains_key(&literal.join("Cargo.toml")) {
                continue;
            }
            let mut selected = false;
            for directory in manifests.keys().filter_map(|path| path.parent()) {
                check()?;
                if workspace_member_pattern_matches(root, member, directory) {
                    selected = true;
                    break;
                }
            }
            if !selected {
                return every_manifest();
            }
        }
        match invocation_reach(
            root,
            members,
            manifests,
            cargo_manifests,
            configuration,
            failures,
            &mut |_| false,
            check,
        )? {
            Ok(reached) => open.extend(reached),
            Err(ReachingClosureFailure::InvalidWorkspace(_)) => {}
            Err(
                ReachingClosureFailure::Deterministic(_)
                | ReachingClosureFailure::Transient(_)
                | ReachingClosureFailure::WorkspaceUncertain(_),
            ) => return every_manifest(),
        }
    }
    Ok(open)
}

/// Resolve one owning invocation from an already expanded membership index.
#[allow(clippy::too_many_arguments)]
pub(super) fn workspace_failure_for_context(
    path: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    root_members: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    configuration: &RustCargoConfiguration,
    failures: &RustSelectedWorkspaceFailures,
    root_cache: &mut BTreeMap<PathBuf, RootValidation>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<Option<String>, String> {
    check()?;
    if let Some(error) = failures.error_for_manifest(path) {
        return Ok(Some(error.to_owned()));
    }
    let Some(mount) = manifests.get(path) else {
        return Ok(None);
    };
    let directory = path.parent().unwrap_or(Path::new(""));
    let Some(root) =
        selected_invocation_owner(directory, mount, manifests, cargo_manifests, Path::new(""))
            .or_else(|| {
                cargo_workspace_manifest_directory(
                    Path::new(""),
                    directory,
                    &mount.document,
                    cargo_manifests,
                )
            })
    else {
        return Ok(None);
    };
    if let Some(status) = root_cache.get(&root) {
        return Ok(status.error().map(str::to_owned));
    }
    let standalone;
    let members = if let Some(members) = root_members.get(&root) {
        members
    } else if root == directory && mount.facts.package.is_some() {
        standalone = match expanded_invocation_members(
            Path::new(""),
            &root,
            &BTreeSet::from([path.to_path_buf()]),
            manifests,
            cargo_manifests,
            configuration,
            check,
        ) {
            Ok(members) => members,
            Err(
                ReachingClosureFailure::InvalidWorkspace(error)
                | ReachingClosureFailure::WorkspaceUncertain(error),
            ) => return Ok(Some(error)),
            Err(
                ReachingClosureFailure::Deterministic(error)
                | ReachingClosureFailure::Transient(error),
            ) => return Err(error),
        };
        &standalone
    } else {
        return Ok(None);
    };
    let status = validate_feature_root(
        &root,
        members,
        manifests,
        cargo_manifests,
        configuration,
        failures,
        check,
    )?;
    let error = status.error().map(str::to_owned);
    root_cache.insert(root, status);
    Ok(error)
}

/// Expand exactly the packages Cargo treats as members of this invocation.
/// Those, and only those, contribute their dev-only edges.
#[allow(clippy::too_many_arguments)]
fn expanded_invocation_members(
    project_root: &Path,
    root: &Path,
    seeds: &BTreeSet<PathBuf>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeSet<PathBuf>, ReachingClosureFailure> {
    const MAX_MEMBERSHIP_WORK: usize = 1_000_000;
    const MAX_INVOCATION_MEMBERS: usize = 16_384;
    let mut roots = BTreeMap::from([(root.to_path_buf(), seeds.clone())]);
    let mut work = 0usize;
    let mut limit = false;
    let result = expand_workspace_members(
        project_root,
        manifests,
        cargo_manifests,
        configuration,
        &mut roots,
        &mut || {
            check()?;
            work += 1;
            if work > MAX_MEMBERSHIP_WORK {
                limit = true;
                return Err("Cargo workspace membership limit exceeded".into());
            }
            Ok(())
        },
    );
    if limit {
        return Err(ReachingClosureFailure::WorkspaceUncertain(
            "Cargo workspace membership limit exceeded".into(),
        ));
    }
    result.map_err(ReachingClosureFailure::Transient)?;
    let members = roots.remove(root).expect("root retained by expansion");
    if members.len() > MAX_INVOCATION_MEMBERS {
        return Err(ReachingClosureFailure::WorkspaceUncertain(
            "Cargo invocation manifest limit exceeded".into(),
        ));
    }
    Ok(members)
}

/// One invocation walk over all selected member seeds and their declared
/// path dependencies. Optional effective patches are inputs of the acquired
/// build configuration. A proven invalid input wins over unrelated unknowns.
#[allow(clippy::too_many_arguments)]
fn invocation_validation_for_inputs(
    project_root: &Path,
    root: &Path,
    seeds: &BTreeSet<PathBuf>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: Option<&RustCargoConfiguration>,
    member_configuration_may_override: bool,
    failures: &RustSelectedWorkspaceFailures,
    absent_dependency: &mut impl FnMut(&Path) -> bool,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeSet<PathBuf>, ReachingClosureFailure> {
    const MAX_INVOCATION_MANIFESTS: usize = 16_384;
    const MAX_INVOCATION_EDGES: usize = 1_000_000;
    if seeds.len() > MAX_INVOCATION_MANIFESTS {
        return Err(ReachingClosureFailure::WorkspaceUncertain(
            "Cargo invocation manifest limit exceeded".into(),
        ));
    }
    let mut edges = 0usize;
    if let Some(error) = failures.failed_roots().get(root) {
        return Err(ReachingClosureFailure::InvalidWorkspace(error.clone()));
    }
    let root_path = root.join("Cargo.toml");
    let Some(root_manifest) = manifests.get(&root_path) else {
        return Err(ReachingClosureFailure::Transient(
            "missing Cargo workspace root".into(),
        ));
    };
    // The boolean records a patch candidate not proved to be effective. A
    // direct path to the same manifest must still be visited as certain.
    let mut pending: Vec<(PathBuf, bool)> =
        seeds.iter().cloned().map(|path| (path, false)).collect();
    pending.push((root_path, false));
    let mut generic_error = None;
    let mut workspace_uncertainty = None;
    if let Some(configuration) = configuration {
        let RustCargoLocalPatchCandidates {
            directories,
            incomplete,
            unknown_path_base,
        } = effective_workspace_patch_directories(
            project_root,
            root,
            &root_manifest.document,
            configuration,
            check,
        )
        .map_err(|error| match error {
            PatchTraversalError::Budget => ReachingClosureFailure::WorkspaceUncertain(
                "Cargo patch traversal limit exceeded".into(),
            ),
            PatchTraversalError::Cancelled(error) => ReachingClosureFailure::Transient(error),
        })?;
        if let Some(error) = incomplete {
            generic_error = Some(ReachingClosureFailure::Deterministic(error));
        }
        if unknown_path_base {
            workspace_uncertainty = Some("unresolved Cargo patch path base".into());
        }
        let incomplete_acquisition = !configuration.acquisition_is_complete(root);
        for (directory, uncertain_selection) in directories {
            let uncertain_patch =
                incomplete_acquisition || uncertain_selection || member_configuration_may_override;
            edges += 1;
            if edges > MAX_INVOCATION_EDGES {
                return Err(ReachingClosureFailure::WorkspaceUncertain(
                    "Cargo invocation edge limit exceeded".into(),
                ));
            }
            check().map_err(ReachingClosureFailure::Transient)?;
            let path = directory.join("Cargo.toml");
            if let Some(error) = failures.intrinsic_error_for_manifest(&path) {
                if !uncertain_patch {
                    return Err(ReachingClosureFailure::InvalidWorkspace(error.to_owned()));
                }
                workspace_uncertainty
                    .get_or_insert_with(|| format!("unproved Cargo patch selection: {error}"));
                continue;
            }
            if manifests.contains_key(&path) {
                pending.push((path, uncertain_patch));
            } else {
                generic_error.get_or_insert_with(|| {
                    ReachingClosureFailure::Transient(format!(
                        "local Cargo patch is not selected: {}",
                        path.display()
                    ))
                });
            }
        }
    }
    let mut certain = BTreeSet::new();
    let mut uncertain = BTreeSet::new();
    while let Some((path, uncertain_patch)) = pending.pop() {
        check().map_err(ReachingClosureFailure::Transient)?;
        if uncertain_patch {
            if certain.contains(&path) || !uncertain.insert(path.clone()) {
                continue;
            }
        } else if !certain.insert(path.clone()) {
            continue;
        }
        if certain.len().saturating_add(uncertain.len()) > MAX_INVOCATION_MANIFESTS {
            return Err(ReachingClosureFailure::WorkspaceUncertain(
                "Cargo invocation manifest limit exceeded".into(),
            ));
        }
        if let Some(error) = failures.intrinsic_error_for_manifest(&path) {
            if !uncertain_patch {
                return Err(ReachingClosureFailure::InvalidWorkspace(error.to_owned()));
            }
            workspace_uncertainty
                .get_or_insert_with(|| format!("unproved Cargo patch selection: {error}"));
            continue;
        }
        let Some(mount) = manifests.get(&path) else {
            generic_error.get_or_insert_with(|| {
                ReachingClosureFailure::Transient(format!(
                    "selected Cargo dependency is missing: {}",
                    path.display()
                ))
            });
            continue;
        };
        if !failures.intrinsic_complete
            && let Some((_, error)) =
                invalid_inherited_member(project_root, &path, manifests, cargo_manifests)
        {
            if !uncertain_patch {
                return Err(ReachingClosureFailure::InvalidWorkspace(error));
            }
            workspace_uncertainty
                .get_or_insert_with(|| format!("unproved Cargo patch selection: {error}"));
            continue;
        }
        let directory = path.parent().unwrap_or(Path::new(""));
        for (kind, _, table) in cargo_dependency_tables_with_kind(&mount.document) {
            if kind == crate::cargo_routes::RustCargoDependencyKind::Development
                && !seeds.contains(&path)
            {
                continue;
            }
            for (name, raw) in table {
                edges += 1;
                if edges > MAX_INVOCATION_EDGES {
                    return Err(ReachingClosureFailure::WorkspaceUncertain(
                        "Cargo invocation edge limit exceeded".into(),
                    ));
                }
                check().map_err(ReachingClosureFailure::Transient)?;
                let Some((value, base)) = cargo_dependency_value(
                    project_root,
                    directory,
                    &mount.document,
                    name,
                    raw,
                    cargo_manifests,
                ) else {
                    let error = format!("unresolved Cargo dependency {name} in {}", path.display());
                    if raw.get("workspace").and_then(toml::Value::as_bool) == Some(true) {
                        workspace_uncertainty.get_or_insert(error);
                    } else {
                        generic_error.get_or_insert(ReachingClosureFailure::Transient(error));
                    }
                    continue;
                };
                if crate::cargo_routes::cargo_dependency_path_base_unknown(value) {
                    workspace_uncertainty.get_or_insert_with(|| {
                        format!(
                            "unresolved Cargo dependency path base for {name} in {}",
                            path.display()
                        )
                    });
                    continue;
                }
                if !crate::cargo_config::cargo_dependency_fields_known(raw)
                    || !crate::cargo_config::cargo_dependency_fields_known(value)
                {
                    generic_error.get_or_insert_with(|| {
                        ReachingClosureFailure::Deterministic(format!(
                            "unclassified Cargo dependency {name} in {}",
                            path.display()
                        ))
                    });
                    // Cargo can ignore extra fields while still loading the
                    // structured path. Keep the generic gap and inspect it.
                }
                if let Some(local) = value.get("path") {
                    let Some(target) = local.as_str().and_then(|local| {
                        crate::cargo_routes::cargo_selected_path(
                            project_root,
                            &base,
                            Path::new(local),
                        )
                    }) else {
                        generic_error.get_or_insert_with(|| {
                            ReachingClosureFailure::Deterministic(
                                "invalid or escaping Cargo dependency path".into(),
                            )
                        });
                        continue;
                    };
                    let manifest = target.join("Cargo.toml");
                    if let Some(error) = failures.intrinsic_error_for_manifest(&manifest) {
                        if !uncertain_patch {
                            return Err(ReachingClosureFailure::InvalidWorkspace(error.to_owned()));
                        }
                        workspace_uncertainty.get_or_insert_with(|| {
                            format!("unproved Cargo patch selection: {error}")
                        });
                    } else if manifests.contains_key(&manifest) {
                        pending.push((manifest, uncertain_patch));
                    } else if !absent_dependency(&target) {
                        generic_error.get_or_insert_with(|| {
                            ReachingClosureFailure::Transient(format!(
                                "local Cargo dependency is not selected: {}",
                                manifest.display()
                            ))
                        });
                    }
                }
            }
        }
    }
    if let Some(error) = workspace_uncertainty {
        return Err(ReachingClosureFailure::WorkspaceUncertain(error));
    }
    if let Some(error) = generic_error {
        return Err(error);
    }
    certain.extend(uncertain);
    Ok(certain)
}

fn attribute_workspace_failures(
    project_root: &Path,
    result: &mut RustSelectedWorkspaceFailures,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    failed: &BTreeSet<PathBuf>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    for (path, mount) in manifests {
        check()?;
        let directory = path.parent().unwrap_or(Path::new(""));
        let explicit = mount
            .document
            .get("package")
            .and_then(|p| p.get("workspace"));
        let owner =
            selected_invocation_owner(directory, mount, manifests, cargo_manifests, project_root)
                .or_else(|| {
                    cargo_workspace_manifest_directory(
                        project_root,
                        directory,
                        &mount.document,
                        cargo_manifests,
                    )
                });
        let mut error = owner.as_ref().and_then(|root| result.roots.get(root));
        if explicit.is_none() {
            // A rejected ancestor may be the implicit owner. Stop at a
            // nearer acquired [workspace], which Cargo treats independently.
            for ancestor in directory.ancestors() {
                if failed.contains(&ancestor.join("Cargo.toml")) {
                    error = result.roots.get(ancestor);
                    break;
                }
                if manifests
                    .get(&ancestor.join("Cargo.toml"))
                    .is_some_and(|m| m.facts.is_workspace)
                {
                    break;
                }
            }
        }
        if let Some(error) = error {
            result.affected.insert(path.clone(), error.clone());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn workspace_failures_from_inputs(
    project_root: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    root_members: &BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    _configuration: &RustCargoConfiguration,
    failed: &BTreeSet<PathBuf>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<RustSelectedWorkspaceFailures, String> {
    let mut result = RustSelectedWorkspaceFailures::default();
    if failed.is_empty() && !manifests.values().any(has_inherited_dependency) {
        result.intrinsic_complete = true;
        return Ok(result);
    }
    for path in failed {
        result.roots.insert(
            path.parent().unwrap_or(Path::new("")).to_path_buf(),
            format!("failed Cargo manifest {}", path.display()),
        );
    }
    for path in failed {
        result.intrinsic.insert(
            path.clone(),
            format!("failed Cargo manifest {}", path.display()),
        );
    }
    attribute_workspace_failures(
        project_root,
        &mut result,
        manifests,
        cargo_manifests,
        failed,
        check,
    )?;
    result.intrinsic.extend(
        result
            .affected
            .iter()
            .map(|(path, error)| (path.clone(), error.clone())),
    );
    // A selected package's own consumed declaration is intrinsic even when
    // the invocation currently being evaluated is owned by another workspace.
    for path in manifests.keys() {
        check()?;
        if let Some((_, error)) =
            invalid_inherited_member(project_root, path, manifests, cargo_manifests)
        {
            result.intrinsic.entry(path.clone()).or_insert(error);
        }
    }
    result.intrinsic_complete = true;
    for root in root_members.keys() {
        check()?;
        if let Some(owner) = manifests.get(&root.join("Cargo.toml"))
            && owner.facts.is_workspace
        {
            for path in failed {
                check()?;
                let directory = path.parent().unwrap_or(Path::new(""));
                let Ok(relative) = directory.strip_prefix(root) else {
                    continue;
                };
                let mut excluded = false;
                for pattern in &owner.facts.workspace_excludes {
                    check()?;
                    if workspace_exclusion_covers(project_root, root, pattern, relative, directory)
                    {
                        excluded = true;
                        break;
                    }
                }
                if excluded {
                    continue;
                }
                for pattern in &owner.facts.workspace_members {
                    check()?;
                    if workspace_member_pattern_matches_with_project_root(
                        project_root,
                        root,
                        pattern,
                        directory,
                    ) {
                        result.roots.insert(
                            root.clone(),
                            format!("failed workspace member {}", path.display()),
                        );
                        break;
                    }
                }
            }
        }
    }
    // Validate once per invocation, following all declared local paths without
    // consulting patches or assuming an acquired Cargo configuration.
    for (root, seeds) in root_members {
        check()?;
        let mut stopped = None;
        let status = {
            let mut checked = || match check() {
                Ok(()) => Ok(()),
                Err(error) => {
                    stopped = Some(error.clone());
                    Err(error)
                }
            };
            let configuration = RustCargoConfiguration::default();
            expanded_invocation_members(
                project_root,
                root,
                seeds,
                manifests,
                cargo_manifests,
                &configuration,
                &mut checked,
            )
            .and_then(|members| {
                invocation_validation_for_inputs(
                    project_root,
                    root,
                    &members,
                    manifests,
                    cargo_manifests,
                    None,
                    false,
                    &result,
                    &mut |_| true,
                    &mut checked,
                )
            })
        };
        if let Some(error) = stopped {
            return Err(error);
        }
        if let Err(ReachingClosureFailure::InvalidWorkspace(error)) = status {
            result.roots.insert(root.clone(), error);
        }
    }
    attribute_workspace_failures(
        project_root,
        &mut result,
        manifests,
        cargo_manifests,
        failed,
        check,
    )?;
    Ok(result)
}

impl RustTargetConfigurationWorkspace {
    /// Attribute invalid workspace dependency roots and consumed declarations
    /// to their Cargo invocation. `failed` contains only paths known to have
    /// failed workspace dependency validation, not unrelated mount failures.
    /// An independent nested workspace is a boundary even when an ancestor
    /// manifest failed to mount.
    pub fn workspace_failures(
        &self,
        configuration: &RustCargoConfiguration,
        failed: &BTreeSet<PathBuf>,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<RustSelectedWorkspaceFailures, String> {
        workspace_failures_from_inputs(
            &self.project_root,
            &self.manifests,
            &self.cargo_manifests,
            &self.root_members,
            configuration,
            failed,
            check,
        )
    }

    /// The edition Cargo compiles this manifest's targets with, if every
    /// target agrees with the package edition.
    ///
    /// Cargo gives a target its own edition only when that target's own table
    /// sets one; otherwise it inherits the package edition. A manifest whose
    /// target editions disagree, or whose target table or edition cannot be
    /// read, cannot describe one edition for a source root, so the edition
    /// stays unproved and the unit configuration refuses as Content.
    pub fn check_target_editions(&self, manifest_path: &Path) -> Result<(), String> {
        let manifest = self
            .manifests
            .get(manifest_path)
            .ok_or("missing target manifest")?;
        let document = manifest.document();
        let package_edition = if self.project_root.as_os_str().is_empty() {
            match super::effective_cargo_edition(manifest_path, &self.manifests, &mut |_| true)? {
                super::RustSelectedBuildOutcome::Ready(edition) => edition,
                super::RustSelectedBuildOutcome::Stopped => {
                    return Err("target edition unavailable".into());
                }
            }
        } else {
            let directory = manifest_path.parent().unwrap_or(Path::new(""));
            let edition = crate::cargo_routes::cargo_package_edition(
                &self.project_root,
                directory,
                document,
                &self.cargo_manifests,
            )
            .ok_or("target edition unavailable")?;
            super::parse_cargo_edition(&edition)?
        };
        let check = |table: &toml::Table| -> Result<(), String> {
            let Some(value) = table.get("edition") else {
                return Ok(());
            };
            let edition = value.as_str().ok_or("target edition is not a string")?;
            let edition = super::parse_cargo_edition(edition)
                .map_err(|_| "target edition is not parseable")?;
            if edition != package_edition {
                return Err("target edition differs from the package edition".into());
            }
            Ok(())
        };
        if let Some(lib) = document.get("lib") {
            let table = lib.as_table().ok_or("malformed Cargo library target")?;
            check(table)?;
        }
        for name in ["bin", "example", "test", "bench"] {
            let Some(table) = document.get(name) else {
                continue;
            };
            let entries = table.as_array().ok_or("malformed Cargo target table")?;
            for entry in entries {
                let entry = entry.as_table().ok_or("malformed Cargo target entry")?;
                check(entry)?;
            }
        }
        Ok(())
    }

    /// Exact retained manifests used by this selected configuration.
    pub fn manifests(&self) -> &BTreeMap<PathBuf, RustSelectedManifestMount> {
        &self.manifests
    }

    /// The same Cargo documents indexed by their parent directory.
    pub fn cargo_manifests(&self) -> &CargoHashMap<PathBuf, RustCargoManifestDocument> {
        &self.cargo_manifests
    }

    pub fn new(manifests: Vec<RustSelectedManifestMount>) -> Self {
        Self::new_with_check(manifests, &mut || Ok(()))
            .expect("unconditionally continuing configuration preparation")
    }

    pub fn new_with_check(
        manifests: Vec<RustSelectedManifestMount>,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<Self, String> {
        Self::new_with_project_root_and_check(manifests, Path::new(""), check)
    }

    /// Use an acquired physical project directory to resolve absolute Cargo paths.
    pub fn new_with_project_root_and_check(
        manifests: Vec<RustSelectedManifestMount>,
        project_root: &Path,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<Self, String> {
        let mut selected = BTreeMap::new();
        let mut cargo_manifests = CargoHashMap::default();
        for manifest in manifests {
            check()?;
            cargo_manifests.insert(
                manifest
                    .relative_path
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf(),
                manifest.document.clone(),
            );
            selected.insert(manifest.relative_path.clone(), manifest);
        }
        let (mut root_members, mut root_members_complete) =
            workspace_seed_members_with_check(project_root, &selected, &cargo_manifests, check)?;
        // Excluded packages can be invoked as independent Cargo roots even
        // though they do not belong to the enclosing discovery inventory.
        for (path, manifest) in selected.iter().filter(|(_, m)| m.facts.package.is_some()) {
            let directory = path.parent().unwrap_or(Path::new(""));
            if let Some(pointer) = manifest
                .document
                .get("package")
                .and_then(|p| p.get("workspace"))
            {
                let valid = pointer
                    .as_str()
                    .and_then(|p| {
                        crate::cargo_routes::cargo_selected_path(
                            project_root,
                            directory,
                            Path::new(p),
                        )
                    })
                    .and_then(|p| selected.get(&p.join("Cargo.toml")))
                    .is_some_and(|m| m.facts.is_workspace);
                if !valid {
                    root_members_complete = false;
                }
            }
            if let Some(root) = cargo_selected_workspace_directory(
                project_root,
                directory,
                &manifest.document,
                &cargo_manifests,
            ) && let Some(owner) = selected.get(&root.join("Cargo.toml"))
                && !workspace_claims_package_with_project_root(
                    project_root,
                    &root,
                    &owner.facts,
                    directory,
                )
            {
                if directory.starts_with(&root) {
                    root_members
                        .entry(directory.to_path_buf())
                        .or_default()
                        .insert(path.clone());
                } else {
                    root_members_complete = false;
                }
            }
        }
        Ok(Self {
            project_root: project_root.to_path_buf(),
            manifests: selected,
            cargo_manifests,
            root_members,
            root_members_complete,
            features: BTreeMap::new(),
        })
    }

    /// Explicit workspace member seeds, discovered once for this fence.
    /// False means some package's workspace identity could not be resolved.
    pub fn root_members(&self) -> (&BTreeMap<PathBuf, BTreeSet<PathBuf>>, bool) {
        (&self.root_members, self.root_members_complete)
    }

    /// Keep unrelated owner failures global, but exclude a package whose
    /// explicit workspace is known to have failed workspace validation.
    pub fn root_members_with_failures(
        &self,
        failures: &RustSelectedWorkspaceFailures,
    ) -> (&BTreeMap<PathBuf, BTreeSet<PathBuf>>, bool) {
        if self.root_members_complete {
            return (&self.root_members, true);
        }
        let complete = self
            .manifests
            .iter()
            .filter(|(_, mount)| mount.facts.package.is_some())
            .all(|(path, mount)| {
                let directory = path.parent().unwrap_or(Path::new(""));
                let owner = cargo_selected_workspace_directory(
                    &self.project_root,
                    directory,
                    &mount.document,
                    &self.cargo_manifests,
                );
                let pointer_valid = mount
                    .document
                    .get("package")
                    .and_then(|p| p.get("workspace"))
                    .is_none_or(|pointer| {
                        pointer
                            .as_str()
                            .and_then(|p| {
                                crate::cargo_routes::cargo_selected_path(
                                    &self.project_root,
                                    directory,
                                    Path::new(p),
                                )
                            })
                            .and_then(|p| self.manifests.get(&p.join("Cargo.toml")))
                            .is_some_and(|owner| owner.facts.is_workspace)
                    });
                let resolved = owner.as_ref().and_then(|root| {
                    self.manifests
                        .get(&root.join("Cargo.toml"))
                        .map(|workspace| (root, workspace))
                });
                let valid = pointer_valid
                    && resolved.is_some_and(|(root, workspace)| {
                        workspace_member_patterns_selected(
                            &self.project_root,
                            root,
                            &workspace.facts,
                        ) && (workspace_claims_package_with_project_root(
                            &self.project_root,
                            root,
                            &workspace.facts,
                            directory,
                        ) || directory.starts_with(root))
                    });
                valid || failures.affects_manifest(path)
            });
        (&self.root_members, complete)
    }

    /// Explicit members and automatically included local path dependencies for one root.
    pub fn invocation_members(
        &self,
        root: &Path,
        configuration: &RustCargoConfiguration,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<BTreeSet<PathBuf>, String> {
        let seeds = self
            .root_members
            .get(root)
            .ok_or("unknown Cargo build root")?;
        expanded_invocation_members(
            &self.project_root,
            root,
            seeds,
            &self.manifests,
            &self.cargo_manifests,
            configuration,
            check,
        )
        .map_err(|error| match error {
            ReachingClosureFailure::Deterministic(message)
            | ReachingClosureFailure::Transient(message)
            | ReachingClosureFailure::InvalidWorkspace(message)
            | ReachingClosureFailure::WorkspaceUncertain(message) => message,
        })
    }

    /// Conservative local closure for one build root. All declaration kinds,
    /// optional and target-specific edges are retained; patch candidates are
    /// included even if only a transitive external package might request them.
    pub fn reaching_manifests(
        &self,
        root: &Path,
        configuration: &RustCargoConfiguration,
        absent_dependency: &mut impl FnMut(&Path) -> bool,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<BTreeSet<PathBuf>, ReachingClosureFailure> {
        let failures = self
            .workspace_failures(configuration, &BTreeSet::new(), check)
            .map_err(ReachingClosureFailure::Transient)?;
        self.reaching_manifests_with_failures(
            root,
            configuration,
            &failures,
            absent_dependency,
            check,
        )
    }

    pub fn reaching_manifests_with_failures(
        &self,
        root: &Path,
        configuration: &RustCargoConfiguration,
        failures: &RustSelectedWorkspaceFailures,
        absent_dependency: &mut impl FnMut(&Path) -> bool,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<BTreeSet<PathBuf>, ReachingClosureFailure> {
        self.validate_invocation(root, configuration, failures, absent_dependency, check)
    }

    /// Validate one complete Cargo invocation using the selected acquisition.
    /// Callers cache this once per root and acquired configuration.
    pub fn validate_invocation(
        &self,
        root: &Path,
        configuration: &RustCargoConfiguration,
        failures: &RustSelectedWorkspaceFailures,
        absent_dependency: &mut impl FnMut(&Path) -> bool,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<BTreeSet<PathBuf>, ReachingClosureFailure> {
        let seeds = self
            .root_members
            .get(root)
            .ok_or("unknown Cargo build root")?;
        let members = expanded_invocation_members(
            &self.project_root,
            root,
            seeds,
            &self.manifests,
            &self.cargo_manifests,
            configuration,
            check,
        )?;
        self.validate_invocation_with_members(
            root,
            &members,
            configuration,
            false,
            failures,
            absent_dependency,
            check,
        )
    }

    /// Reuse the exact member set returned by `invocation_members` for this root.
    /// If an unexamined member configuration may override root patches, a
    /// patch-only invalidity is uncertain; member and direct-path invalidities
    /// remain definite.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_invocation_with_members(
        &self,
        root: &Path,
        members: &BTreeSet<PathBuf>,
        configuration: &RustCargoConfiguration,
        member_configuration_may_override: bool,
        failures: &RustSelectedWorkspaceFailures,
        absent_dependency: &mut impl FnMut(&Path) -> bool,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<BTreeSet<PathBuf>, ReachingClosureFailure> {
        invocation_validation_for_inputs(
            &self.project_root,
            root,
            members,
            &self.manifests,
            &self.cargo_manifests,
            Some(configuration),
            member_configuration_may_override,
            failures,
            absent_dependency,
            check,
        )
    }

    /// The Cargo invocation owner of a selected package. A rejected ancestor
    /// remains its owner boundary, while a nested workspace shields it. An
    /// unresolved explicit pointer is not an acquired owner.
    pub fn invocation_owner(
        &self,
        manifest_path: &Path,
        failures: &RustSelectedWorkspaceFailures,
    ) -> Option<PathBuf> {
        let manifest = self.manifests.get(manifest_path)?;
        let directory = manifest_path.parent().unwrap_or(Path::new(""));
        let rejected = |root: &Path| {
            let path = root.join("Cargo.toml");
            !self.manifests.contains_key(&path)
                && failures.intrinsic_error_for_manifest(&path).is_some()
        };
        if let Some(pointer) = manifest
            .document
            .get("package")
            .and_then(|p| p.get("workspace"))
        {
            let explicit = crate::cargo_routes::cargo_selected_path(
                &self.project_root,
                directory,
                Path::new(pointer.as_str()?),
            )?;
            if rejected(&explicit) {
                return Some(explicit);
            }
            return selected_invocation_owner(
                directory,
                manifest,
                &self.manifests,
                &self.cargo_manifests,
                &self.project_root,
            );
        }
        for ancestor in directory.ancestors() {
            if rejected(ancestor) {
                return Some(ancestor.to_path_buf());
            }
            if self
                .manifests
                .get(&ancestor.join("Cargo.toml"))
                .is_some_and(|m| m.facts.is_workspace)
            {
                break;
            }
        }
        selected_invocation_owner(
            directory,
            manifest,
            &self.manifests,
            &self.cargo_manifests,
            &self.project_root,
        )
    }

    pub fn directory(&self, manifest_path: &Path) -> Result<PathBuf, String> {
        let manifest = self
            .manifests
            .get(manifest_path)
            .ok_or_else(|| format!("missing manifest {manifest_path:?}"))?;
        let directory = manifest_path.parent().unwrap_or(Path::new(""));
        cargo_selected_workspace_directory(
            &self.project_root,
            directory,
            &manifest.document,
            &self.cargo_manifests,
        )
        .ok_or_else(|| format!("unavailable Cargo workspace for {manifest_path:?}"))
    }

    pub fn configuration(
        &mut self,
        manifest_path: &Path,
        kind: RustCallerTargetKind,
        configuration: &RustCargoConfiguration,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<RustTargetConfiguration, String> {
        self.configuration_with_lock_proofs(manifest_path, kind, configuration, None, None, check)
    }

    pub fn configuration_with_lock_proofs(
        &mut self,
        manifest_path: &Path,
        kind: RustCallerTargetKind,
        configuration: &RustCargoConfiguration,
        proofs: Option<&crate::cargo_lock_identity::CargoLockAssociations>,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<RustTargetConfiguration, String> {
        let directory = self.directory(manifest_path)?;
        self.configuration_for_build_root(
            manifest_path,
            kind,
            &directory,
            configuration,
            proofs,
            budget,
            check,
        )
    }

    /// Evaluate this unit in the Cargo build rooted at `directory`.
    #[allow(clippy::too_many_arguments)]
    pub fn configuration_for_build_root(
        &mut self,
        manifest_path: &Path,
        kind: RustCallerTargetKind,
        directory: &Path,
        configuration: &RustCargoConfiguration,
        proofs: Option<&crate::cargo_lock_identity::CargoLockAssociations>,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<RustTargetConfiguration, String> {
        self.configuration_for_build_root_with_projection(
            manifest_path,
            kind,
            directory,
            configuration,
            proofs,
            budget,
            configuration.standard_root_read_projection(),
            check,
        )
    }

    /// Evaluate with the projection already computed for this immutable acquisition.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn configuration_for_build_root_with_projection(
        &mut self,
        manifest_path: &Path,
        kind: RustCallerTargetKind,
        directory: &Path,
        configuration: &RustCargoConfiguration,
        proofs: Option<&crate::cargo_lock_identity::CargoLockAssociations>,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        projection: Option<[u8; 32]>,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<RustTargetConfiguration, String> {
        let failures = self.workspace_failures(configuration, &BTreeSet::new(), check)?;
        let mut stopped = None;
        let status = self.validate_invocation(
            directory,
            configuration,
            &failures,
            &mut |_| false,
            &mut || match check() {
                Ok(()) => Ok(()),
                Err(error) => {
                    stopped = Some(error.clone());
                    Err(error)
                }
            },
        );
        if let Some(error) = stopped {
            return Err(error);
        }
        if let Err(
            ReachingClosureFailure::InvalidWorkspace(error)
            | ReachingClosureFailure::WorkspaceUncertain(error),
        ) = status
        {
            return Err(error);
        }
        self.configuration_for_build_root_with_projection_and_failures(
            manifest_path,
            kind,
            directory,
            configuration,
            proofs,
            budget,
            projection,
            &failures,
            check,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn configuration_for_build_root_with_projection_and_failures(
        &mut self,
        manifest_path: &Path,
        kind: RustCallerTargetKind,
        directory: &Path,
        configuration: &RustCargoConfiguration,
        proofs: Option<&crate::cargo_lock_identity::CargoLockAssociations>,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        projection: Option<[u8; 32]>,
        failures: &RustSelectedWorkspaceFailures,
        check: &mut impl FnMut() -> Result<(), String>,
    ) -> Result<RustTargetConfiguration, String> {
        if let Some((_, error)) = invalid_inherited_member(
            &self.project_root,
            manifest_path,
            &self.manifests,
            &self.cargo_manifests,
        ) {
            return Err(error);
        }
        if let Some(error) = failures
            .failed_roots()
            .get(directory)
            .map(String::as_str)
            .or_else(|| failures.intrinsic_error_for_manifest(manifest_path))
        {
            return Err(error.to_owned());
        }
        if !self.features.contains_key(directory) {
            let features = fixed_build_features_for_root_with_check(
                &self.manifests,
                &self.cargo_manifests,
                configuration,
                Some(directory),
                Some(&self.root_members),
                None,
                None,
                check,
            )?;
            let features = PreparedFeatures(features);
            let accounted = match budget {
                Some(budget) => brokk_bifrost_core::retention_budget::Accounted::charged_required(
                    budget, features,
                ),
                None => brokk_bifrost_core::retention_budget::Accounted::uncharged(features),
            };
            self.features.insert(directory.to_path_buf(), accounted);
        }
        let manifests = &self.manifests;
        let cargo_manifests = &self.cargo_manifests;
        let features = &self.features[directory].0;
        let unknown_features = BuildFeatures::default();
        let feature = features.get(manifest_path).unwrap_or(&unknown_features);
        let (cfg_atoms, workspace, _) = configuration_atoms(
            manifest_path,
            kind,
            manifests,
            cargo_manifests,
            configuration,
            feature,
            Some(directory),
        )?;
        let RustSelectedBuildOutcome::Ready(edition) =
            effective_cargo_edition(manifest_path, manifests, &mut |_| true)?
        else {
            unreachable!()
        };
        let mut extern_name_gaps = Vec::new();
        if !features.contains_key(manifest_path) {
            extern_name_gaps.push(RustExternNameGap {
                declaring_manifest: manifest_path.to_path_buf(),
                dependency_key: String::new(),
                kind: "unmodeled reaching build".into(),
                target_predicate: None,
                reason: RustExternNameGapReason::ReachingBuildRootUnmodeled,
            });
        }
        let mut extern_names: BTreeSet<_> = configuration_dependencies(
            manifest_path,
            kind,
            manifests,
            cargo_manifests,
            configuration,
            Some(directory),
            &mut extern_name_gaps,
            #[cfg(any(test, feature = "test-support"))]
            false,
        )
        .into_iter()
        .map(|d| d.extern_name)
        .collect();
        // The parsed package fact owns Cargo's [lib].name / normalized package-name
        // rule, also used above by the membership-proved same-package library edge.
        // Configuration cannot discover src/lib.rs, so every non-library target
        // conservatively treats that name as a potential extern.
        if kind != RustCallerTargetKind::Library {
            let package = manifests[manifest_path]
                .facts
                .package
                .as_ref()
                .ok_or_else(|| format!("target manifest has no package: {manifest_path:?}"))?;
            extern_names.insert(package.library_name.clone());
        }
        let mut standard_root_config_gaps = configuration.standard_root_gaps(&workspace);
        if let Some(gaps) = &mut standard_root_config_gaps
            && manifests[manifest_path].has_unmodeled_target()
        {
            gaps.push(crate::cargo_config::RustStandardRootConfigGap::UnknownTarget);
        }
        if let Some(gaps) = &mut standard_root_config_gaps
            && let Some(workspace_manifest) = cargo_manifests.get(&workspace)
        {
            if workspace_manifest.get("replace").is_some() {
                gaps.push(crate::cargo_config::RustStandardRootConfigGap::Replace);
            }
            if workspace_manifest
                .get("profile")
                .is_some_and(crate::cargo_config::profile_has_rustflags)
            {
                gaps.push(crate::cargo_config::RustStandardRootConfigGap::ProfileRustflags);
            }
        }
        let mut result = RustTargetConfiguration {
            standard_root_read_projection: projection,
            standard_root_acquisition_complete: configuration.acquisition_is_complete(&workspace),
            standard_root_rustflags_extern: configuration
                .standard_root_recorded_extern_rustflags(&workspace),
            standard_root_config_gaps,
            extern_names_complete: extern_name_gaps.is_empty(),
            extern_name_gaps,
            cfg_atoms: merge_rust_configuration_atoms(&cfg_atoms, &feature.enabled),
            features: feature.enabled.clone(),
            enabled_dependencies: feature.dependencies.clone(),
            edition,
            extern_names,
            complete: feature.inventory_complete,
        };
        require_locked_patch_selection(
            manifest_path,
            kind,
            manifests,
            cargo_manifests,
            configuration,
            Some(directory),
            proofs,
            &mut result,
        );
        Ok(result)
    }
}

#[allow(clippy::too_many_arguments)]
fn require_locked_patch_selection(
    manifest_path: &Path,
    kind: RustCallerTargetKind,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    build_root: Option<&Path>,
    proofs: Option<&crate::cargo_lock_identity::CargoLockAssociations>,
    result: &mut RustTargetConfiguration,
) {
    use crate::cargo_lock_identity::{CargoLockAssociation, CargoLockAssociationKey};
    let manifest = &manifests[manifest_path];
    let directory = manifest_path.parent().unwrap_or(Path::new(""));
    for fact in
        manifest.facts.dependencies.iter().filter(|fact| {
            dependency_available(fact.kind, kind, kind != RustCallerTargetKind::Build)
        })
    {
        let Some((value, _)) = crate::cargo_routes::cargo_dependency_value(
            Path::new(""),
            directory,
            &manifest.document,
            &fact.manifest_name,
            fact.source_value(&manifest.document),
            cargo_manifests,
        ) else {
            continue;
        };
        // An explicit string `package` key establishes the binding
        // independently of the library, even when its value equals the
        // dependency key; a path dependency selects its manifest directly. A
        // malformed non-string package is no rename and keeps the proof
        // requirement.
        if value.get("package").and_then(toml::Value::as_str).is_some()
            || value.get("path").is_some()
        {
            continue;
        }
        let candidate = crate::cargo_routes::cargo_dependency_directory_for_build_root(
            Path::new(""),
            directory,
            &manifest.document,
            &fact.manifest_name,
            fact.source_value(&manifest.document),
            cargo_manifests,
            configuration,
            build_root,
            &mut normalize_selected_path,
        );
        let Some(candidate) = candidate else { continue };
        let key = CargoLockAssociationKey {
            owner_manifest: manifest_path.to_path_buf(),
            owner_manifest_oid: manifest.content_oid,
            dependency_key: fact.manifest_name.clone(),
            dependency_kind: fact.kind,
            target_predicate: fact.target_predicate.clone(),
        };
        let selected_path = candidate.join("Cargo.toml");
        let selected = proofs
            .and_then(|proofs| proofs.get(&key))
            .is_some_and(|proof| {
                let CargoLockAssociation::LocalPatch { package, evidence } = proof else {
                    return false;
                };
                let Some(mount) = manifests.get(&selected_path) else {
                    return false;
                };
                package.source.is_none()
                    && package.source_kind == crate::cargo_lock_identity::CargoLockSourceKind::Path
                    && evidence.manifest == selected_path
                    && evidence.manifest_oid == mount.content_oid
                    && package.key == key
                    && mount
                        .facts
                        .package
                        .as_ref()
                        .is_some_and(|selected| selected.package_name == package.name)
            });
        if !selected {
            result.extern_name_gaps.push(RustExternNameGap {
                declaring_manifest: manifest_path.to_path_buf(),
                dependency_key: fact.manifest_name.clone(),
                kind: format!("{:?}", fact.kind),
                target_predicate: fact.target_predicate.clone(),
                reason: RustExternNameGapReason::PatchedDependencySelectionUnproven,
            });
        }
    }
    result.extern_names_complete = result.extern_name_gaps.is_empty();
}

/// The same feature-atom encoding used by persisted crate contexts.
pub fn merge_rust_configuration_atoms(
    cfg: &BTreeSet<String>,
    features: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut atoms = cfg.clone();
    atoms.extend(
        features
            .iter()
            .map(|feature| format!("feature = {feature:?}")),
    );
    atoms
}

fn configuration_atoms(
    manifest_path: &Path,
    kind: RustCallerTargetKind,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    features: &BuildFeatures,
    build_root: Option<&Path>,
) -> Result<
    (
        BTreeSet<String>,
        PathBuf,
        crate::cargo_config::RustCompileContext,
    ),
    String,
> {
    let manifest = manifests
        .get(manifest_path)
        .ok_or_else(|| format!("missing manifest {manifest_path:?}"))?;
    let directory = manifest_path.parent().unwrap_or(Path::new(""));
    let owner = cargo_selected_workspace_directory(
        Path::new(""),
        directory,
        &manifest.document,
        cargo_manifests,
    )
    .ok_or_else(|| format!("unavailable Cargo workspace for {manifest_path:?}"))?;
    let workspace = build_root.map(Path::to_path_buf).unwrap_or(owner);
    let (mut atoms, compile) = if kind == RustCallerTargetKind::Build
        || manifest_feature_platform(&manifest.document) == FeaturePlatform::Host
    {
        (
            configuration.host_cfg_atoms(&workspace),
            configuration.host_compile_context(&workspace),
        )
    } else {
        (
            configuration.cfg_atoms(&workspace),
            configuration.compile_context(&workspace),
        )
    };
    if !features.complete {
        atoms.insert(crate::cfg::INCOMPLETE_FEATURES_ATOM.to_string());
    }
    Ok((atoms, workspace, compile))
}

#[allow(clippy::too_many_arguments)]
fn configuration_dependencies(
    manifest_path: &Path,
    kind: RustCallerTargetKind,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    build_root: Option<&Path>,
    gaps: &mut Vec<RustExternNameGap>,
    #[cfg(any(test, feature = "test-support"))] legacy_dependencies: bool,
) -> Vec<RustCrateDependency> {
    let manifest = &manifests[manifest_path];
    manifest
        .facts
        .dependencies
        .iter()
        .filter(|dependency| {
            #[cfg(any(test, feature = "test-support"))]
            if legacy_dependencies && dependency.target_predicate.is_some() {
                return false;
            }
            dependency_available(dependency.kind, kind, kind != RustCallerTargetKind::Build)
        })
        .map(|fact| {
            let selected_dependency =
                crate::cargo_routes::cargo_dependency_directory_for_build_root(
                    Path::new(""),
                    manifest_path.parent().unwrap_or(Path::new("")),
                    &manifest.document,
                    &fact.manifest_name,
                    fact.source_value(&manifest.document),
                    cargo_manifests,
                    configuration,
                    build_root,
                    &mut normalize_selected_path,
                )
                .map(|directory| directory.join("Cargo.toml"));
            let dependency_path = selected_dependency
                .as_ref()
                .filter(|path| {
                    manifests
                        .get(*path)
                        .is_some_and(|m| m.facts.package.is_some())
                })
                .cloned();
            #[cfg(any(test, feature = "test-support"))]
            if legacy_dependencies {
                return RustCrateDependency {
                    extern_name: fact.exposed_name.clone(),
                    extern_name_gap: None,
                    key: fact.manifest_name.clone(),
                    kind: fact.kind,
                    target_predicate: fact.target_predicate.clone(),
                    manifest_path: dependency_path,
                };
            }
            let effective = crate::cargo_routes::cargo_dependency_value(
                Path::new(""),
                manifest_path.parent().unwrap_or(Path::new("")),
                &manifest.document,
                &fact.manifest_name,
                fact.source_value(&manifest.document),
                cargo_manifests,
            );
            // Cargo uses the dependency key as the extern name whenever
            // `package` is explicit, even when its value equals that key.
            let explicit_package = effective
                .as_ref()
                .and_then(|(value, _)| value.get("package"))
                .and_then(toml::Value::as_str)
                .is_some();
            let mut name_gap = None;
            if !explicit_package {
                // The shared route accepts a candidate patch only after its
                // selected manifest matches. Version requirements cannot
                // certify that route when another candidate or an explicitly
                // different package makes its applicability uncertain.
                let patch_uncertain = effective.as_ref().is_some_and(|(value, _)| {
                    value.is_str()
                        || (value.get("version").is_some() && value.get("path").is_none())
                }) && selected_dependency.is_some()
                    && build_root
                        .map(Path::to_path_buf)
                        .or_else(|| {
                            cargo_selected_workspace_directory(
                                Path::new(""),
                                manifest_path.parent().unwrap_or(Path::new("")),
                                &manifest.document,
                                cargo_manifests,
                            )
                        })
                        .is_none_or(|workspace| {
                            let (patches, incomplete) =
                                crate::cargo_routes::cargo_dependency_patches_checked(
                                    &workspace,
                                    "crates-io",
                                    cargo_manifests,
                                    configuration,
                                );
                            if incomplete {
                                return true;
                            }
                            patches
                                .iter()
                                .filter(|patch| patch.package_name() == fact.manifest_name)
                                .count()
                                != 1
                        });
                let reason = if effective.is_none() || patch_uncertain {
                    Some(RustExternNameGapReason::EffectiveDependencyUnresolved)
                } else if selected_dependency
                    .as_ref()
                    .and_then(|p| manifests.get(p))
                    .is_some_and(|m| m.facts.package.is_none())
                {
                    Some(RustExternNameGapReason::SelectedManifestHasNoPackage)
                } else if dependency_path.is_none() {
                    Some(RustExternNameGapReason::UnrenamedManifestNotSelected)
                } else {
                    None
                };
                name_gap = reason;
                if let Some(reason) = reason {
                    gaps.push(RustExternNameGap {
                        declaring_manifest: manifest_path.to_path_buf(),
                        dependency_key: fact.manifest_name.clone(),
                        kind: format!("{:?}", fact.kind),
                        target_predicate: fact.target_predicate.clone(),
                        reason,
                    });
                }
            }
            let extern_name = if explicit_package {
                None
            } else {
                dependency_path
                    .as_ref()
                    .and_then(|path| manifests.get(path))
                    .and_then(|manifest| manifest.facts.package.as_ref())
                    .map(|package| package.library_name.clone())
            }
            .unwrap_or_else(|| fact.exposed_name.clone());
            RustCrateDependency {
                extern_name,
                extern_name_gap: name_gap,
                key: fact.manifest_name.clone(),
                kind: fact.kind,
                target_predicate: fact.target_predicate.clone(),
                manifest_path: dependency_path,
            }
        })
        .collect()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FeaturePlatform {
    Target,
    Host,
}

fn manifest_feature_platform(manifest: &RustCargoManifestDocument) -> FeaturePlatform {
    if manifest.declares_proc_macro_library() {
        FeaturePlatform::Host
    } else {
        FeaturePlatform::Target
    }
}

#[derive(Default)]
struct FeatureUnit {
    enabled: BTreeSet<String>,
    dependencies: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct BuildFeatures {
    enabled: BTreeSet<String>,
    /// Optional dependencies the inventory's strong/weak feature handling
    /// activated (helper/feat and dep:helper, never helper?/feat).
    dependencies: BTreeSet<String>,
    complete: bool,
    inventory_complete: bool,
}

// The fixed point below models resolver 2/3. Resolver 1 can enable additional
// features through host and inactive-platform requests, so absence is unknown.
fn has_separated_feature_resolver(
    workspace: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    documents: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
) -> Option<bool> {
    let path = workspace.join("Cargo.toml");
    let root = manifests.get(&path)?;
    if root
        .document
        .get("workspace")
        .is_some_and(|v| !v.is_table())
        || root.document.get("package").is_some_and(|v| !v.is_table())
    {
        return None;
    }
    let workspace_resolver = root
        .document
        .get("workspace")
        .and_then(|v| v.get("resolver"));
    let package = root.document.get("package");
    let package_resolver = package.and_then(|v| v.get("resolver"));
    if workspace_resolver.is_some() && package_resolver.is_some() {
        return None;
    }
    if let Some(resolver) = workspace_resolver.or(package_resolver) {
        return match resolver.as_str() {
            Some("1") => Some(false),
            Some("2" | "3") => Some(true),
            _ => None,
        };
    }
    if package.is_none() {
        return Some(false);
    }
    match crate::cargo_routes::cargo_package_edition(
        Path::new(""),
        workspace,
        &root.document,
        documents,
    )
    .as_deref()
    {
        Some("2015" | "2018") => Some(false),
        Some("2021" | "2024") => Some(true),
        _ => None,
    }
}

// Shared by parsed member discovery and expected-but-unparsed identities.
pub(super) fn workspace_member_pattern_matches(
    workspace: &Path,
    member: &Path,
    directory: &Path,
) -> bool {
    workspace_member_pattern_matches_with_project_root(Path::new(""), workspace, member, directory)
}

fn workspace_member_pattern_matches_with_project_root(
    project_root: &Path,
    workspace: &Path,
    member: &Path,
    directory: &Path,
) -> bool {
    let Some(member) = crate::cargo_routes::cargo_selected_path(project_root, workspace, member)
    else {
        // The legacy rootless path keeps its existing conservative matching.
        // With an acquired root, an escaping path cannot establish membership.
        return project_root.as_os_str().is_empty();
    };
    member == directory
        || member.to_str().is_none_or(|pattern| {
            glob::Pattern::new(pattern).map_or(true, |pattern| {
                pattern.matches_path_with(
                    directory,
                    glob::MatchOptions {
                        require_literal_separator: true,
                        ..Default::default()
                    },
                )
            })
        })
}

// Shared Cargo workspace membership, including optional path dependencies and
// exclusions. Discovery must use the same membership as feature unification.
pub(super) fn workspace_member_manifests(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
) -> BTreeMap<PathBuf, BTreeSet<PathBuf>> {
    workspace_member_manifests_with_check(manifests, cargo_manifests, configuration, &mut || Ok(()))
        .expect("unconditionally continuing workspace discovery")
}

pub(super) fn workspace_member_manifests_with_check(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeMap<PathBuf, BTreeSet<PathBuf>>, String> {
    let (mut roots, _) =
        workspace_seed_members_with_check(Path::new(""), manifests, cargo_manifests, check)?;
    expand_workspace_members(
        Path::new(""),
        manifests,
        cargo_manifests,
        configuration,
        &mut roots,
        check,
    )?;
    Ok(roots)
}

pub(super) fn workspace_seed_members_with_check(
    project_root: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<(BTreeMap<PathBuf, BTreeSet<PathBuf>>, bool), String> {
    let mut roots = BTreeMap::<PathBuf, BTreeSet<PathBuf>>::new();
    let mut complete = true;
    for (path, manifest) in manifests.iter().filter(|(_, m)| m.facts.package.is_some()) {
        check()?;
        let directory = path.parent().expect("manifest has a directory");
        let Some(workspace) = cargo_selected_workspace_directory(
            project_root,
            directory,
            &manifest.document,
            cargo_manifests,
        ) else {
            // A broken package.workspace pointer has no feature-unification root.
            // The result below retains the package with incomplete features.
            complete = false;
            continue;
        };
        let Some(workspace_manifest) = manifests.get(&workspace.join("Cargo.toml")) else {
            // The selected listing can omit the workspace manifest.
            complete = false;
            continue;
        };
        if !workspace_member_patterns_selected(project_root, &workspace, &workspace_manifest.facts)
        {
            complete = false;
        }
        if !workspace_claims_package_with_project_root(
            project_root,
            &workspace,
            &workspace_manifest.facts,
            directory,
        ) {
            // Retaining an excluded manifest does not include its package in
            // this build. Its own explicit workspace would be a separate root.
            continue;
        }
        let member = directory == workspace
            || workspace_manifest
                .facts
                .workspace_members
                .iter()
                .any(|member| {
                    workspace_member_pattern_matches_with_project_root(
                        project_root,
                        &workspace,
                        member,
                        directory,
                    )
                });
        if member {
            roots.entry(workspace).or_default().insert(path.clone());
        }
    }
    Ok((roots, complete))
}

#[allow(clippy::too_many_arguments)]
fn expand_workspace_members(
    project_root: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    _configuration: &RustCargoConfiguration,
    roots: &mut BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    use crate::cargo_routes::cargo_dependency_tables_with_kind;
    // Path dependencies under a workspace root automatically become members,
    // even when optional; an excluded or nested workspace keeps its boundary.
    // A registry dependency redirected by [patch] is not an implicit member.
    for (workspace, members) in roots {
        let mut pending: Vec<_> = members.iter().cloned().collect();
        while let Some(path) = pending.pop() {
            check()?;
            let manifest = &manifests[&path];
            for (_, _, table) in cargo_dependency_tables_with_kind(&manifest.document) {
                for (name, value) in table {
                    check()?;
                    let directory = path.parent().expect("manifest has a directory");
                    let Some((effective, base)) = cargo_dependency_value(
                        project_root,
                        directory,
                        &manifest.document,
                        name,
                        value,
                        cargo_manifests,
                    ) else {
                        continue;
                    };
                    if crate::cargo_routes::cargo_dependency_path_base_unknown(effective) {
                        continue;
                    }
                    let Some(target) = effective
                        .get("path")
                        .and_then(toml::Value::as_str)
                        .and_then(|local| {
                            crate::cargo_routes::cargo_selected_path(
                                project_root,
                                &base,
                                Path::new(local),
                            )
                        })
                        .map(|directory| directory.join("Cargo.toml"))
                        .filter(|target| {
                            manifests
                                .get(target)
                                .is_some_and(|m| m.facts.package.is_some())
                        })
                    else {
                        continue;
                    };
                    let target_directory = target.parent().expect("manifest has a directory");
                    let Some(target_workspace) = cargo_selected_workspace_directory(
                        project_root,
                        target_directory,
                        &manifests[&target].document,
                        cargo_manifests,
                    ) else {
                        // A retained dependency can have an unresolved workspace pointer.
                        continue;
                    };
                    if target_workspace == *workspace
                        && workspace_claims_package_with_project_root(
                            project_root,
                            workspace,
                            &manifests[&workspace.join("Cargo.toml")].facts,
                            target_directory,
                        )
                        && members.insert(target.clone())
                    {
                        pending.push(target);
                    }
                }
            }
        }
    }
    Ok(())
}

fn dependency_feature_suppressed(feature_table: Option<&toml::Table>, dependency: &str) -> bool {
    feature_table.is_some_and(|table| {
        table
            .values()
            .filter_map(toml::Value::as_array)
            .flatten()
            .any(|value| value.as_str() == Some(&format!("dep:{dependency}")))
    })
}

// One inventory request owns these maps. No activation graph survives it.
#[cfg(any(test, feature = "test-support"))]
fn fixed_build_features(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
) -> Result<BTreeMap<PathBuf, BuildFeatures>, String> {
    fixed_build_features_with_check(manifests, cargo_manifests, configuration, &mut || Ok(()))
}

#[cfg(any(test, feature = "test-support"))]
fn fixed_build_features_with_check(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeMap<PathBuf, BuildFeatures>, String> {
    fixed_build_features_for_root_with_check(
        manifests,
        cargo_manifests,
        configuration,
        None,
        None,
        None,
        None,
        check,
    )
}

#[allow(clippy::too_many_arguments)]
fn fixed_build_features_for_root_with_check(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    only_workspace: Option<&Path>,
    seeds: Option<&BTreeMap<PathBuf, BTreeSet<PathBuf>>>,
    prepared_roots: Option<&BTreeMap<PathBuf, BTreeSet<PathBuf>>>,
    validation: Option<&BTreeMap<PathBuf, RootValidation>>,
    check: &mut impl FnMut() -> Result<(), String>,
) -> Result<BTreeMap<PathBuf, BuildFeatures>, String> {
    fixed_build_features_for_root_with_edition(
        manifests,
        cargo_manifests,
        configuration,
        only_workspace,
        seeds,
        prepared_roots,
        validation,
        check,
        &mut |path, mount, documents| {
            crate::cargo_routes::cargo_package_edition(
                Path::new(""),
                path.parent().unwrap_or(Path::new("")),
                &mount.document,
                documents,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn fixed_build_features_for_root_with_edition(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    only_workspace: Option<&Path>,
    seeds: Option<&BTreeMap<PathBuf, BTreeSet<PathBuf>>>,
    prepared_roots: Option<&BTreeMap<PathBuf, BTreeSet<PathBuf>>>,
    validation: Option<&BTreeMap<PathBuf, RootValidation>>,
    check: &mut impl FnMut() -> Result<(), String>,
    edition_for: &mut impl FnMut(
        &Path,
        &RustSelectedManifestMount,
        &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    ) -> Option<String>,
) -> Result<BTreeMap<PathBuf, BuildFeatures>, String> {
    use crate::cargo_routes::cargo_dependency_tables_with_kind;
    let owned_roots;
    let roots = if let Some(roots) = prepared_roots {
        roots
    } else if let (Some(directory), Some(seeds)) = (only_workspace, seeds) {
        let mut roots = BTreeMap::new();
        if let Some(members) = seeds.get(directory) {
            roots.insert(directory.to_path_buf(), members.clone());
        }
        expand_workspace_members(
            Path::new(""),
            manifests,
            cargo_manifests,
            configuration,
            &mut roots,
            check,
        )?;
        owned_roots = roots;
        &owned_roots
    } else {
        owned_roots = workspace_member_manifests_with_check(
            manifests,
            cargo_manifests,
            configuration,
            check,
        )?;
        &owned_roots
    };
    let mut results = BTreeMap::<PathBuf, Vec<BuildFeatures>>::new();
    let mut member_features = BTreeMap::new();
    let mut editions = BTreeMap::<PathBuf, Option<String>>::new();
    for (workspace, members) in roots {
        if only_workspace.is_some_and(|root| root != workspace.as_path()) {
            continue;
        }
        check()?;
        let root_validation = validation.and_then(|status| status.get(workspace));
        if matches!(root_validation, Some(RootValidation::Invalid(_))) {
            continue;
        }
        let root_certain = !matches!(root_validation, Some(RootValidation::Uncertain(_)));
        let separated = has_separated_feature_resolver(workspace, manifests, cargo_manifests);
        let has_override = configuration.may_override_feature_sources(workspace)
            || manifests
                .get(&workspace.join("Cargo.toml"))
                .is_none_or(|root| {
                    root.document.get("replace").is_some() || root.document.get("patch").is_some()
                });
        let platform = |path: &Path| manifest_feature_platform(&manifests[path].document);
        let mut units = BTreeMap::<(PathBuf, FeaturePlatform), FeatureUnit>::new();
        for path in members {
            let unit = units.entry((path.clone(), platform(path))).or_default();
            let manifest = &manifests[path].document;
            let feature_table = manifest.get("features").and_then(toml::Value::as_table);
            unit.enabled.extend(
                feature_table
                    .into_iter()
                    .flat_map(|table| table.keys())
                    .cloned(),
            );
            // Cargo's optional dependency names are features unless dep:name
            // explicitly suppresses them anywhere in the feature table.
            for (_, _, dependencies) in cargo_dependency_tables_with_kind(manifest) {
                for (name, raw) in dependencies {
                    if raw.get("optional").and_then(toml::Value::as_bool) == Some(true)
                        && !dependency_feature_suppressed(feature_table, name)
                    {
                        unit.enabled.insert(name.clone());
                    }
                }
            }
            member_features.insert(
                path.clone(),
                (
                    if separated.is_some() {
                        unit.enabled.clone()
                    } else {
                        BTreeSet::new()
                    },
                    root_certain && separated.is_some(),
                ),
            );
        }
        let mut complete = root_certain && separated.is_some();
        let mut v1_could_differ = false;
        loop {
            check()?;
            let mut additions = Vec::new();
            for ((path, context), unit) in &units {
                check()?;
                let manifest = &manifests[path];
                let feature_table = manifest
                    .document
                    .get("features")
                    .and_then(toml::Value::as_table);
                let mut enabled_dependencies = unit.dependencies.clone();
                let mut forwarding = Vec::new();
                for feature in &unit.enabled {
                    if let Some(values) = feature_table
                        .and_then(|table| table.get(feature))
                        .and_then(toml::Value::as_array)
                    {
                        for value in values {
                            let value = value
                                .as_str()
                                .ok_or_else(|| format!("invalid feature in {path:?}"))?;
                            if let Some(dependency) = value.strip_prefix("dep:") {
                                enabled_dependencies.insert(dependency.to_string());
                                additions.push((
                                    (path.clone(), *context),
                                    None,
                                    Some(dependency.to_string()),
                                ));
                            } else if let Some((dependency, feature)) = value.split_once('/') {
                                let weak = dependency.ends_with('?');
                                let dependency = dependency.trim_end_matches('?');
                                if !weak {
                                    enabled_dependencies.insert(dependency.to_string());
                                    additions.push((
                                        (path.clone(), *context),
                                        None,
                                        Some(dependency.to_string()),
                                    ));
                                    let suppressed =
                                        dependency_feature_suppressed(feature_table, dependency);
                                    let optional =
                                        cargo_dependency_tables_with_kind(&manifest.document)
                                            .iter()
                                            .any(|(_, _, table)| {
                                                table.get(dependency).is_some_and(|raw| {
                                                    raw.get("optional")
                                                        .and_then(toml::Value::as_bool)
                                                        == Some(true)
                                                })
                                            });
                                    if optional && !suppressed {
                                        additions.push((
                                            (path.clone(), *context),
                                            Some(dependency.to_string()),
                                            None,
                                        ));
                                    }
                                }
                                forwarding.push((dependency, feature));
                            } else {
                                additions.push((
                                    (path.clone(), *context),
                                    Some(value.to_string()),
                                    None,
                                ));
                            }
                        }
                    } else {
                        // Cargo's implicit optional-dependency feature is absent
                        // when an explicit dep:name reference suppresses it.
                        enabled_dependencies.insert(feature.clone());
                        additions.push(((path.clone(), *context), None, Some(feature.clone())));
                    }
                }
                let mut dependency_tables = Vec::new();
                for (kind, predicate, dependencies) in
                    cargo_dependency_tables_with_kind(&manifest.document)
                {
                    // A host request can participate in v1 unification even
                    // when its dependency manifest is not retained.
                    if kind == crate::cargo_routes::RustCargoDependencyKind::Build
                        && !dependencies.is_empty()
                    {
                        v1_could_differ = true;
                    }
                    if kind == crate::cargo_routes::RustCargoDependencyKind::Development
                        && (!members.contains(path) || *context != platform(path))
                    {
                        if members.contains(path) && !dependencies.is_empty() {
                            v1_could_differ = true;
                        }
                        continue;
                    }
                    let edition = editions
                        .entry(path.clone())
                        .or_insert_with(|| edition_for(path, manifest, cargo_manifests));
                    for (name, raw) in dependencies {
                        if kind != crate::cargo_routes::RustCargoDependencyKind::Development
                            && (raw.get("path").is_some() || raw.get("git").is_some())
                        {
                            continue;
                        }
                        let valid = edition.as_deref().is_some_and(|edition| {
                            cargo_dependency_value(
                                Path::new(""),
                                path.parent().expect("manifest directory"),
                                &manifest.document,
                                name,
                                raw,
                                cargo_manifests,
                            )
                            .is_some_and(|(effective, _)| {
                                if effective.get("path").is_some() || effective.get("git").is_some()
                                {
                                    return kind
                                        != crate::cargo_routes::RustCargoDependencyKind::Development
                                        || raw.get("optional").and_then(toml::Value::as_bool)
                                            != Some(true);
                                }
                                crate::cargo_manifest::validate_dependency_request(
                                    name, raw, effective, edition, kind,
                                )
                                .is_ok()
                            })
                        });
                        if !valid {
                            complete = false;
                        }
                    }
                    let selected = predicate.map(|predicate| {
                        if kind == crate::cargo_routes::RustCargoDependencyKind::Build
                            || *context == FeaturePlatform::Host
                        {
                            configuration.host_dependency_predicate(predicate)
                        } else {
                            configuration.dependency_predicate(workspace, predicate)
                        }
                    });
                    match selected {
                        Some(Some(false)) => {
                            v1_could_differ |= !dependencies.is_empty();
                            continue;
                        }
                        Some(None) => {
                            complete = false;
                            continue;
                        }
                        _ => dependency_tables.push((kind, dependencies)),
                    }
                }
                let mut normal_dependencies = BTreeSet::new();
                let mut build_dependencies = BTreeSet::new();
                for (kind, dependencies) in &dependency_tables {
                    for (name, raw) in *dependencies {
                        if raw.get("optional").and_then(toml::Value::as_bool) != Some(true) {
                            if *kind == crate::cargo_routes::RustCargoDependencyKind::Build {
                                build_dependencies.insert(name);
                            } else {
                                // Dev requests unify with normal requests, while
                                // a build edge cannot enable an optional normal edge.
                                normal_dependencies.insert(name);
                            }
                        }
                    }
                }
                for name in &enabled_dependencies {
                    additions.push(((path.clone(), *context), None, Some(name.clone())));
                }
                for (kind, dependencies) in dependency_tables {
                    for (name, raw) in dependencies {
                        let nonoptional =
                            if kind == crate::cargo_routes::RustCargoDependencyKind::Build {
                                &build_dependencies
                            } else {
                                &normal_dependencies
                            };
                        if raw.get("optional").and_then(toml::Value::as_bool) == Some(true)
                            && !enabled_dependencies.contains(name)
                            && !nonoptional.contains(name)
                        {
                            continue;
                        }
                        let Some(target) = inventory_dependency_manifest_for_root(
                            path,
                            name,
                            raw,
                            manifests,
                            cargo_manifests,
                            configuration,
                            Some(workspace),
                        ) else {
                            // Cargo normalizes published manifests and ignores
                            // path dependencies, unlike arbitrary git manifests:
                            // https://doc.rust-lang.org/cargo/commands/cargo-package.html
                            // Any override can redirect registry packages, including
                            // a git patch whose manifest can name workspace paths:
                            // https://doc.rust-lang.org/cargo/reference/overriding-dependencies.html
                            let edition = editions
                                .entry(path.clone())
                                .or_insert_with(|| edition_for(path, manifest, cargo_manifests));
                            let registry = edition.as_deref().is_some_and(|edition| {
                                cargo_dependency_value(
                                    Path::new(""),
                                    path.parent().expect("manifest directory"),
                                    &manifest.document,
                                    name,
                                    raw,
                                    cargo_manifests,
                                )
                                .is_some_and(|(value, _)| {
                                    crate::cargo_config::cargo_dependency_fields_known(raw)
                                        && crate::cargo_config::cargo_dependency_fields_known(value)
                                        && raw.get("path").is_none()
                                        && raw.get("git").is_none()
                                        && value.get("path").is_none()
                                        && value.get("git").is_none()
                                        && value.get("workspace").is_none()
                                        && crate::cargo_manifest::validate_dependency_request(
                                            name, raw, value, edition, kind,
                                        )
                                        .is_ok()
                                })
                            });
                            if separated != Some(true) || has_override || !registry {
                                complete = false;
                            }
                            continue;
                        };
                        let target_platform = if kind
                            == crate::cargo_routes::RustCargoDependencyKind::Build
                            || *context == FeaturePlatform::Host
                        {
                            FeaturePlatform::Host
                        } else {
                            platform(&target)
                        };
                        // A host transition can hide a second v1 feature request,
                        // including an optional edge omitted by the v2 walk.
                        if target_platform != *context {
                            v1_could_differ = true;
                        }
                        let key = (target, target_platform);
                        additions.push((key.clone(), None, None));
                        let inherited = cargo_dependency_value(
                            Path::new(""),
                            path.parent().expect("manifest directory"),
                            &manifest.document,
                            name,
                            raw,
                            cargo_manifests,
                        )
                        .map(|(value, _)| value);
                        let sources = [Some(raw), inherited];
                        let default_features = |value: &toml::Value| {
                            value
                                .get("default-features")
                                .or_else(|| value.get("default_features"))
                                .and_then(toml::Value::as_bool)
                        };
                        let defaults = if raw.get("workspace").and_then(toml::Value::as_bool)
                            == Some(true)
                        {
                            check()?;
                            let edition = editions
                                .entry(path.clone())
                                .or_insert_with(|| edition_for(path, manifest, cargo_manifests));
                            match (inherited, edition.as_deref()) {
                                (Some(value), Some(edition)) => {
                                    crate::cargo_manifest::inherited_dependency_default_features(
                                        value, raw, edition,
                                    )
                                }
                                _ => {
                                    complete = false;
                                    false
                                }
                            }
                        } else {
                            default_features(raw) != Some(false)
                        };
                        if defaults
                            && manifests[&key.0]
                                .document
                                .get("features")
                                .and_then(|table| table.get("default"))
                                .is_some()
                        {
                            additions.push((key.clone(), Some("default".to_string()), None));
                        }
                        for source in sources.into_iter().flatten() {
                            for feature in source
                                .get("features")
                                .and_then(toml::Value::as_array)
                                .into_iter()
                                .flatten()
                            {
                                let feature = feature.as_str().ok_or_else(|| {
                                    format!("invalid dependency feature in {path:?}")
                                })?;
                                additions.push((key.clone(), Some(feature.to_string()), None));
                            }
                        }
                        for (dependency, feature) in &forwarding {
                            if *dependency == name {
                                additions.push((key.clone(), Some(feature.to_string()), None));
                            }
                        }
                    }
                }
            }
            let mut changed = false;
            for (key, feature, dependency) in additions {
                changed |= !units.contains_key(&key);
                let unit = units.entry(key).or_default();
                if let Some(feature) = feature {
                    changed |= unit.enabled.insert(feature);
                }
                if let Some(dependency) = dependency {
                    changed |= unit.dependencies.insert(dependency);
                }
            }
            if !changed {
                break;
            }
        }
        // Even without an explicit transition, member seeds and incoming host
        // requests can reach one package under both contexts.
        v1_could_differ |= units.keys().any(|(path, context)| {
            let other = match context {
                FeaturePlatform::Host => FeaturePlatform::Target,
                FeaturePlatform::Target => FeaturePlatform::Host,
            };
            units.contains_key(&(path.clone(), other))
        });
        if separated == Some(false) && v1_could_differ {
            complete = false;
        }
        for ((path, _), unit) in units {
            results.entry(path).or_default().push(BuildFeatures {
                enabled: if separated.is_some() {
                    unit.enabled
                } else {
                    BTreeSet::new()
                },
                dependencies: unit.dependencies,
                complete,
                inventory_complete: complete,
            });
        }
    }
    let paths: Vec<PathBuf> = if only_workspace.is_some() {
        results.keys().cloned().collect()
    } else {
        manifests
            .iter()
            .filter(|(_, m)| m.facts.package.is_some())
            .map(|(p, _)| p.clone())
            .collect()
    };
    Ok(paths
        .into_iter()
        .map(|path| {
            let configurations = results.remove(&path).unwrap_or_default();
            let enabled = configurations
                .iter()
                .map(|features| features.enabled.clone())
                .reduce(|left, right| left.intersection(&right).cloned().collect())
                .unwrap_or_default();
            let dependencies = configurations
                .iter()
                .flat_map(|features| features.dependencies.iter().cloned())
                .collect();
            let complete = !configurations.is_empty()
                && configurations
                    .iter()
                    .all(|features| features.complete && features.enabled == enabled);
            // A member's all-features selection certifies its own feature
            // universe even when an outgoing dependency is missing. Preserve
            // the separate topology incompleteness and host/target disagreement.
            let inventory_complete = complete;
            let (enabled, complete) = member_features.remove(&path).unwrap_or((enabled, complete));
            (
                path,
                BuildFeatures {
                    enabled,
                    dependencies,
                    complete,
                    inventory_complete,
                },
            )
        })
        .collect())
}

fn inventory_dependency_manifest_for_root(
    path: &Path,
    name: &str,
    value: &toml::Value,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    cargo_manifests: &CargoHashMap<PathBuf, RustCargoManifestDocument>,
    configuration: &RustCargoConfiguration,
    build_root: Option<&Path>,
) -> Option<PathBuf> {
    let directory = crate::cargo_routes::cargo_dependency_directory_for_build_root(
        Path::new(""),
        path.parent().expect("manifest directory"),
        &manifests[path].document,
        name,
        value,
        cargo_manifests,
        configuration,
        build_root,
        &mut normalize_selected_path,
    )?;
    let target = directory.join("Cargo.toml");
    manifests
        .get(&target)
        .filter(|manifest| manifest.facts.package.is_some())
        .map(|_| target)
}

#[cfg(test)]
mod tests {
    /// An absolute project root on the host: `/bifrost/...` has no drive on
    /// Windows, so it is not absolute there and would test nothing.
    fn r8_project_root() -> std::path::PathBuf {
        if cfg!(windows) {
            std::path::PathBuf::from(r"C:\bifrost\r8-project")
        } else {
            std::path::PathBuf::from("/bifrost/r8-project")
        }
    }

    #[test]
    fn physical_root_resolves_absolute_owner_and_inherited_edition() {
        use super::*;
        let project_root = r8_project_root();
        let project = project_root.as_path();
        let r8 = project.display();
        let manifests = vec![
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nmembers=['app']\n[workspace.package]\nedition='2024'\n[workspace.dependencies]\nitem={path='item',default_features=false}\n").unwrap(),
            RustSelectedManifestMount::from_source("app/Cargo.toml", &format!("[package]\nname='app'\nworkspace='{r8}'\nedition.workspace=true\n[dependencies]\nitem={{workspace=true}}\n")).unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new_with_project_root_and_check(
            manifests.clone(),
            project,
            &mut || Ok(()),
        )
        .unwrap();
        assert!(workspace.root_members().1);
        assert!(workspace.root_members().0[Path::new("")].contains(Path::new("app/Cargo.toml")));
        assert!(
            workspace
                .check_target_editions(Path::new("app/Cargo.toml"))
                .is_ok()
        );
        let config = RustCargoConfiguration::default().with_acquisition_complete(true);
        let failures = workspace
            .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
            .unwrap();
        assert!(failures.affects_manifest(Path::new("app/Cargo.toml")));
        assert_eq!(
            workspace
                .invocation_owner(Path::new("app/Cargo.toml"), &failures)
                .as_deref(),
            Some(Path::new(""))
        );
        assert!(matches!(
            workspace.validate_invocation(
                Path::new(""),
                &config,
                &failures,
                &mut |_| true,
                &mut || Ok(())
            ),
            Err(ReachingClosureFailure::InvalidWorkspace(_))
        ));
        let rootless = RustTargetConfigurationWorkspace::new(manifests);
        assert!(!rootless.root_members().1);
        assert!(
            rootless
                .invocation_owner(
                    Path::new("app/Cargo.toml"),
                    &RustSelectedWorkspaceFailures::default()
                )
                .is_none()
        );
        // The absolute pointer still names a rejected owner even though its
        // manifest was dropped during eager validation.
        let orphan = RustSelectedManifestMount::from_source(
            "app/Cargo.toml",
            &format!("[package]\nname='app'\nworkspace='{r8}'\n"),
        )
        .unwrap();
        let workspace = RustTargetConfigurationWorkspace::new_with_project_root_and_check(
            vec![orphan],
            project,
            &mut || Ok(()),
        )
        .unwrap();
        let failures = workspace
            .workspace_failures(
                &config,
                &BTreeSet::from([PathBuf::from("Cargo.toml")]),
                &mut || Ok(()),
            )
            .unwrap();
        assert_eq!(
            workspace
                .invocation_owner(Path::new("app/Cargo.toml"), &failures)
                .as_deref(),
            Some(Path::new(""))
        );
        assert!(
            failures
                .intrinsic_error_for_manifest(Path::new("app/Cargo.toml"))
                .is_some()
        );
    }

    #[test]
    fn physical_root_validates_absolute_members_and_contained_path_hops() {
        use super::*;
        let project_root = r8_project_root();
        let project = project_root.as_path();
        let r8 = project.display();
        for (dependency, rejected) in [
            (format!("{r8}/local"), true),
            (format!("{r8}/../outside/local"), false),
            (format!("{r8}-other/local"), false),
        ] {
            let manifests = vec![
                RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nmembers=['driver','sibling']\n[workspace.dependencies]\nbroken={}\n").unwrap(),
                RustSelectedManifestMount::from_source("driver/Cargo.toml", &format!("[package]\nname='driver'\n[dependencies]\nlocal={{path='{dependency}'}}\n")).unwrap(),
                RustSelectedManifestMount::from_source("sibling/Cargo.toml", "[package]\nname='sibling'\n").unwrap(),
                RustSelectedManifestMount::from_source("local/Cargo.toml", "[package]\nname='local'\n[dependencies]\nbroken={workspace=true}\n").unwrap(),
            ];
            let config = RustCargoConfiguration::default().with_acquisition_complete(true);
            let workspace = RustTargetConfigurationWorkspace::new_with_project_root_and_check(
                manifests.clone(),
                project,
                &mut || Ok(()),
            )
            .unwrap();
            let members = workspace
                .invocation_members(Path::new(""), &config, &mut || Ok(()))
                .unwrap();
            assert_eq!(
                members.contains(Path::new("local/Cargo.toml")),
                rejected,
                "{dependency}"
            );
            let failures = workspace
                .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert_eq!(
                failures.affects_manifest(Path::new("sibling/Cargo.toml")),
                rejected,
                "{dependency}"
            );
            let status = workspace.validate_invocation(
                Path::new(""),
                &config,
                &failures,
                &mut |_| false,
                &mut || Ok(()),
            );
            assert_eq!(
                matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                rejected,
                "{dependency}"
            );
            if !rejected {
                assert!(
                    status.is_err(),
                    "an external path is not selected: {dependency}"
                );
            }
            let rootless = RustTargetConfigurationWorkspace::new(manifests);
            let failures = rootless
                .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(
                !failures.affects_manifest(Path::new("sibling/Cargo.toml")),
                "rootless {dependency}"
            );
        }
        let workspace = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            &format!("[workspace]\nmembers=['{r8}/local']\n"),
        )
        .unwrap();
        let member =
            RustSelectedManifestMount::from_source("local/Cargo.toml", "[package]\nname='local'\n")
                .unwrap();
        let rooted = RustTargetConfigurationWorkspace::new_with_project_root_and_check(
            vec![workspace, member],
            project,
            &mut || Ok(()),
        )
        .unwrap();
        assert!(rooted.root_members().0[Path::new("")].contains(Path::new("local/Cargo.toml")));
        let external = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            &format!("[workspace]\nmembers=['{r8}-other/local']\n"),
        )
        .unwrap();
        let member =
            RustSelectedManifestMount::from_source("local/Cargo.toml", "[package]\nname='local'\n")
                .unwrap();
        let rooted = RustTargetConfigurationWorkspace::new_with_project_root_and_check(
            vec![external, member],
            project,
            &mut || Ok(()),
        )
        .unwrap();
        assert!(!rooted.root_members().1);
        assert!(
            !rooted
                .root_members_with_failures(&RustSelectedWorkspaceFailures::default())
                .1
        );
        assert!(
            !rooted
                .root_members()
                .0
                .get(Path::new(""))
                .is_some_and(|members| members.contains(Path::new("local/Cargo.toml")))
        );
    }

    #[test]
    fn physical_root_validates_absolute_manifest_and_configuration_patches() {
        use super::*;
        let project_root = r8_project_root();
        let project = project_root.as_path();
        let r8 = project.display();
        for config_patch in [false, true] {
            let patch = format!("[patch.crates-io]\nlocal={{path='{r8}/local'}}\n");
            let root = if config_patch {
                "[workspace]\nmembers=['driver']\n[workspace.dependencies]\nbroken={}\n".to_owned()
            } else {
                format!(
                    "[workspace]\nmembers=['driver']\n[workspace.dependencies]\nbroken={{}}\n{patch}"
                )
            };
            let manifests = vec![
                RustSelectedManifestMount::from_source("Cargo.toml", &root).unwrap(),
                RustSelectedManifestMount::from_source("driver/Cargo.toml", "[package]\nname='driver'\n").unwrap(),
                RustSelectedManifestMount::from_source("local/Cargo.toml", "[package]\nname='local'\nversion='1.0.0'\n[dependencies]\nbroken={workspace=true}\n").unwrap(),
            ];
            let config = if config_patch {
                RustCargoConfiguration::from_files([(
                    PathBuf::from(".cargo/config.toml"),
                    crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                        patch.as_bytes(),
                    )
                    .unwrap(),
                )])
            } else {
                RustCargoConfiguration::default()
            }
            .with_acquisition_complete(true);
            let workspace = RustTargetConfigurationWorkspace::new_with_project_root_and_check(
                manifests.clone(),
                project,
                &mut || Ok(()),
            )
            .unwrap();
            let failures = workspace
                .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(!failures.failed_roots().contains_key(Path::new("")));
            assert!(
                matches!(
                    workspace.validate_invocation(
                        Path::new(""),
                        &config,
                        &failures,
                        &mut |_| true,
                        &mut || Ok(())
                    ),
                    Err(ReachingClosureFailure::InvalidWorkspace(_))
                ),
                "config patch {config_patch}"
            );
            let rootless = RustTargetConfigurationWorkspace::new(manifests);
            let failures = rootless
                .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(
                !matches!(
                    rootless.validate_invocation(
                        Path::new(""),
                        &config,
                        &failures,
                        &mut |_| true,
                        &mut || Ok(())
                    ),
                    Err(ReachingClosureFailure::InvalidWorkspace(_))
                ),
                "rootless config patch {config_patch}"
            );
        }
    }

    #[test]
    fn feature_editions_are_resolved_only_for_reached_declarers() {
        use super::*;
        let mut manifests = BTreeMap::new();
        let mut roots = BTreeMap::new();
        for number in 0..64 {
            let root = format!("workspace{number:02}");
            let root_manifest = format!("{root}/Cargo.toml");
            let app = format!("{root}/app/Cargo.toml");
            for (path, source) in [
                (
                    root_manifest,
                    "[workspace]\nresolver='2'\nmembers=['app']\n[workspace.package]\nedition='2021'\n[workspace.dependencies]\na={path='a'}\nb={path='b'}\n",
                ),
                (
                    app.clone(),
                    "[package]\nname='app'\nedition.workspace=true\n[dependencies]\na={workspace=true}\nb={workspace=true}\n",
                ),
                (
                    format!("{root}/a/Cargo.toml"),
                    "[package]\nname='a'\n[workspace]\nresolver='2'\n[features]\ndefault=['extra']\nextra=[]\n",
                ),
                (
                    format!("{root}/b/Cargo.toml"),
                    "[package]\nname='b'\n[workspace]\nresolver='2'\n[features]\ndefault=['extra']\nextra=[]\n",
                ),
            ] {
                let mount = RustSelectedManifestMount::from_source(path.as_str(), source).unwrap();
                manifests.insert(PathBuf::from(path), mount);
            }
            roots.insert(PathBuf::from(root), BTreeSet::from([PathBuf::from(app)]));
        }
        let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
        let config = RustCargoConfiguration::default().with_acquisition_complete(true);
        for unknown in [false, true] {
            let mut resolved = Vec::new();
            let features = fixed_build_features_for_root_with_edition(
                &manifests,
                &documents,
                &config,
                Some(Path::new("workspace00")),
                None,
                Some(&roots),
                None,
                &mut || Ok(()),
                &mut |path, mount, documents| {
                    resolved.push(path.to_path_buf());
                    if unknown {
                        None
                    } else {
                        crate::cargo_routes::cargo_package_edition(
                            Path::new(""),
                            path.parent().unwrap(),
                            &mount.document,
                            documents,
                        )
                    }
                },
            )
            .unwrap();
            assert_eq!(resolved, [PathBuf::from("workspace00/app/Cargo.toml")]);
            assert_eq!(
                features[Path::new("workspace00/app/Cargo.toml")].inventory_complete,
                !unknown
            );
            assert_eq!(
                features[Path::new("workspace00/a/Cargo.toml")].complete,
                !unknown
            );
            assert!(!features.contains_key(Path::new("workspace01/app/Cargo.toml")));
        }
        let checks = std::cell::Cell::new(0usize);
        let first_edition = std::cell::Cell::new(None);
        fixed_build_features_for_root_with_edition(
            &manifests,
            &documents,
            &config,
            Some(Path::new("workspace00")),
            None,
            Some(&roots),
            None,
            &mut || {
                checks.set(checks.get() + 1);
                Ok(())
            },
            &mut |_, _, _| {
                first_edition.set(Some(checks.get()));
                None
            },
        )
        .unwrap();
        let stop_at = first_edition.get().unwrap();
        checks.set(0);
        let cancelled = fixed_build_features_for_root_with_edition(
            &manifests,
            &documents,
            &config,
            Some(Path::new("workspace00")),
            None,
            Some(&roots),
            None,
            &mut || {
                checks.set(checks.get() + 1);
                if checks.get() == stop_at {
                    Err("cancelled edition".into())
                } else {
                    Ok(())
                }
            },
            &mut |_, _, _| panic!("edition resolution followed cancellation"),
        );
        assert_eq!(cancelled.unwrap_err(), "cancelled edition");
    }

    #[test]
    fn invalid_invocation_does_not_contribute_features_or_optional_edges() {
        use super::*;
        let mounts = vec![
            RustSelectedManifestMount::from_source("good/Cargo.toml", "[package]\nname='good'\n[workspace]\nresolver='2'\n[dependencies]\nshared={path='../pool/shared',default-features=false}\n").unwrap(),
            RustSelectedManifestMount::from_source("bad/Cargo.toml", "[package]\nname='bad'\n[workspace]\nresolver='2'\n[workspace.dependencies]\ninvalid={}\n[dependencies]\nshared={path='../pool/shared',default-features=false,features=['enable']}\ninvalid={workspace=true}\n").unwrap(),
            RustSelectedManifestMount::from_source("pool/Cargo.toml", "[workspace]\nresolver='2'\nmembers=[]\n").unwrap(),
            RustSelectedManifestMount::from_source("pool/shared/Cargo.toml", "[package]\nname='shared'\n[features]\nenable=['dep:opt']\n[dependencies]\nopt={path='../opt',optional=true}\n").unwrap(),
            RustSelectedManifestMount::from_source("pool/opt/Cargo.toml", "[package]\nname='opt'\n").unwrap(),
        ];
        let manifests: BTreeMap<_, _> = mounts
            .iter()
            .cloned()
            .map(|m| (m.relative_path.clone(), m))
            .collect();
        let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
        let config = RustCargoConfiguration::default().with_acquisition_complete(true);
        let roots =
            workspace_member_manifests_with_check(&manifests, &documents, &config, &mut || Ok(()))
                .unwrap();
        let seeds = workspace_seed_members_with_check(
            Path::new(""),
            &manifests,
            &documents,
            &mut || Ok(()),
        )
        .unwrap()
        .0;
        let failures = workspace_failures_from_inputs(
            Path::new(""),
            &manifests,
            &documents,
            &seeds,
            &config,
            &BTreeSet::new(),
            &mut || Ok(()),
        )
        .unwrap();
        let mut statuses = BTreeMap::new();
        for (root, members) in &roots {
            statuses.insert(
                root.clone(),
                validate_feature_root(
                    root,
                    members,
                    &manifests,
                    &documents,
                    &config,
                    &failures,
                    &mut || Ok(()),
                )
                .unwrap(),
            );
        }
        assert!(matches!(
            statuses[Path::new("bad")],
            RootValidation::Invalid(_)
        ));
        let build = |statuses: &BTreeMap<PathBuf, RootValidation>| {
            fixed_build_features_for_root_with_check(
                &manifests,
                &documents,
                &config,
                None,
                None,
                Some(&roots),
                Some(statuses),
                &mut || Ok(()),
            )
            .unwrap()
        };
        let features = build(&statuses);
        let shared = &features[Path::new("pool/shared/Cargo.toml")];
        assert!(shared.complete, "{shared:?}");
        assert!(!shared.enabled.contains("enable"), "{shared:?}");
        assert!(!shared.dependencies.contains("opt"), "{shared:?}");
        let targets = rust_crate_targets_with_workspace_failures(
            [
                "good/src/lib.rs",
                "bad/src/lib.rs",
                "pool/shared/src/lib.rs",
                "pool/opt/src/lib.rs",
            ]
            .into_iter()
            .map(|path| (PathBuf::from(path), Oid::zero())),
            mounts,
            &config,
            &failures,
        )
        .unwrap();
        let shared_target = targets
            .iter()
            .find(|target| target.manifest_path == Path::new("pool/shared/Cargo.toml"))
            .unwrap();
        assert!(shared_target.features_complete, "{shared_target:?}");
        assert!(!shared_target.features.contains("enable"));
        // Unknown invocations remain in the merge and keep the answer partial.
        statuses.insert(
            PathBuf::from("bad"),
            RootValidation::Uncertain("unknown".into()),
        );
        let unknown = build(&statuses);
        let shared = &unknown[Path::new("pool/shared/Cargo.toml")];
        assert!(!shared.complete, "{shared:?}");
        assert!(shared.dependencies.contains("opt"), "{shared:?}");
    }

    #[test]
    fn cancellation_stops_selected_inventory_and_root_validation() {
        use super::*;
        let mounts = vec![
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                "[package]\nname='root'\n[workspace]\n[patch.crates-io]\nfoo={path='foo'}\n",
            )
            .unwrap(),
        ];
        let failures = RustSelectedWorkspaceFailures::default();
        let error = rust_crate_targets_with_workspace_failures_and_check(
            [(PathBuf::from("src/lib.rs"), Oid::zero())],
            mounts.clone(),
            &RustCargoConfiguration::default(),
            &failures,
            &mut || Err("cancelled by test".into()),
        )
        .unwrap_err();
        assert_eq!(error, "cancelled by test");
        let manifests: BTreeMap<_, _> = mounts
            .into_iter()
            .map(|m| (m.relative_path.clone(), m))
            .collect();
        let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
        // The first check enters feature validation; the next check must stop
        // while the invocation's patch index is being traversed.
        let mut checks = 0;
        let status = validate_feature_root(
            Path::new(""),
            &BTreeSet::from([PathBuf::from("Cargo.toml")]),
            &manifests,
            &documents,
            &RustCargoConfiguration::default(),
            &failures,
            &mut || {
                checks += 1;
                if checks >= 2 {
                    Err("cancelled during invocation".into())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(status.unwrap_err(), "cancelled during invocation");
        let roots = BTreeMap::from([(
            PathBuf::new(),
            BTreeSet::from([PathBuf::from("Cargo.toml")]),
        )]);
        let mut feature_checks = 0;
        let features = fixed_build_features_for_root_with_check(
            &manifests,
            &documents,
            &RustCargoConfiguration::default(),
            None,
            None,
            Some(&roots),
            None,
            &mut || {
                feature_checks += 1;
                if feature_checks == 3 {
                    Err("cancelled in feature unit".into())
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(features.unwrap_err(), "cancelled in feature unit");
        let broad = super::super::broad_discovery::rust_broad_target_discovery_completeness_with_workspace_failures_and_check(
            &manifests, &BTreeSet::from([PathBuf::from("src/lib.rs")]), &RustCargoConfiguration::default(),
            &BTreeSet::new(), &failures, &mut || Err("cancelled broad".into()),
        );
        assert_eq!(broad.unwrap_err(), "cancelled broad");
    }

    #[test]
    fn invalid_inherited_workspace_dependency_is_scoped_to_its_owner() {
        use super::*;
        for table in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "target.'cfg(unix)'.dependencies",
        ] {
            let mount =
                |path, source: &str| RustSelectedManifestMount::from_source(path, source).unwrap();
            let manifests = vec![
                mount(
                    "outer/Cargo.toml",
                    "[workspace]\nresolver='2'\nmembers=['bad','good']\n[workspace.package]\nedition='2024'\n[workspace.dependencies]\nwidget={path='widget',default_features=false}\n",
                ),
                mount(
                    "outer/bad/Cargo.toml",
                    &format!(
                        "[package]\nname='bad'\nedition.workspace=true\n[{table}]\nwidget={{workspace=true}}\n"
                    ),
                ),
                mount(
                    "outer/good/Cargo.toml",
                    "[package]\nname='good'\nedition='2021'\n",
                ),
                mount(
                    "outer/nested/Cargo.toml",
                    "[workspace]\nresolver='2'\nmembers=['member']\n",
                ),
                mount(
                    "outer/nested/member/Cargo.toml",
                    "[package]\nname='nested'\nedition='2021'\n",
                ),
            ];
            let workspace = RustTargetConfigurationWorkspace::new(manifests.clone());
            let config = RustCargoConfiguration::default();
            let failures = workspace
                .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(
                failures.affects_manifest(Path::new("outer/bad/Cargo.toml")),
                "{table}"
            );
            assert!(
                failures.affects_manifest(Path::new("outer/good/Cargo.toml")),
                "{table}"
            );
            assert!(
                !failures.affects_manifest(Path::new("outer/nested/member/Cargo.toml")),
                "{table}"
            );
            let paths = [
                "outer/bad/src/lib.rs",
                "outer/good/src/lib.rs",
                "outer/nested/member/src/lib.rs",
            ]
            .into_iter()
            .map(|path| (PathBuf::from(path), Oid::zero()));
            let targets = rust_crate_targets(paths, manifests, &config).unwrap();
            let good = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("outer/good/Cargo.toml"))
                .unwrap();
            assert!(
                !good.inventory_complete && !good.features_complete && good.dependencies.is_empty()
            );
            let nested = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("outer/nested/member/Cargo.toml"))
                .unwrap();
            assert!(nested.inventory_complete, "{nested:?}");
        }
    }

    #[test]
    fn inherited_member_feature_references_reject_the_invocation() {
        for table in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "target.'cfg(unix)'.dependencies",
        ] {
            for entry in ["'1'", "{version='1',features=['root']}"] {
                for (features, invalid) in [
                    ("['member']", false),
                    ("['prefixdep:name']", false),
                    ("['other/feature']", true),
                    ("['dep:other']", true),
                ] {
                    let mount = |path, source: &str| {
                        RustSelectedManifestMount::from_source(path, source).unwrap()
                    };
                    let manifests = vec![
                        mount(
                            "outer/Cargo.toml",
                            &format!(
                                "[workspace]\nmembers=['bad','good']\n[workspace.dependencies]\nwidget={entry}\n"
                            ),
                        ),
                        mount(
                            "outer/bad/Cargo.toml",
                            &format!(
                                "[package]\nname='bad'\nedition='2024'\n[{table}]\nwidget={{workspace=true,features={features}}}\n"
                            ),
                        ),
                        mount("outer/good/Cargo.toml", "[package]\nname='good'\n"),
                    ];
                    let workspace = RustTargetConfigurationWorkspace::new(manifests);
                    let failures = workspace
                        .workspace_failures(
                            &RustCargoConfiguration::default(),
                            &BTreeSet::new(),
                            &mut || Ok(()),
                        )
                        .unwrap();
                    assert_eq!(
                        failures.affects_manifest(Path::new("outer/good/Cargo.toml")),
                        invalid,
                        "{table}; {entry}; {features}"
                    );
                }
            }
        }
    }

    #[test]
    fn unknown_edition_still_rejects_member_feature_references() {
        for (features, invalid) in [
            ("['plain']", false),
            ("['dep:other']", true),
            ("['other/feature']", true),
        ] {
            let mounts = [
                RustSelectedManifestMount::from_source("outer/Cargo.toml", "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget='1'\n").unwrap(),
                RustSelectedManifestMount::from_source("outer/app/Cargo.toml", &format!("[package]\nname='app'\nedition={{workspace=true}}\n[dependencies]\nwidget={{workspace=true,features={features}}}\n")).unwrap(),
            ];
            let manifests: BTreeMap<_, _> = mounts
                .into_iter()
                .map(|m| (m.relative_path.clone(), m))
                .collect();
            let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
            assert_eq!(
                invalid_inherited_member(
                    Path::new(""),
                    Path::new("outer/app/Cargo.toml"),
                    &manifests,
                    &documents
                )
                .is_some(),
                invalid,
                "{features}"
            );
        }
    }

    #[test]
    fn rejected_implicit_owner_does_not_cross_nested_workspace() {
        use super::*;
        // Cargo must parse the ancestor before it can learn that this package
        // is excluded, so a rejected root still blocks the excluded package.
        assert!(RustSelectedManifestMount::from_source(
            "outer/Cargo.toml",
            "[workspace]\nexclude=['member']\n[workspace.dependencies]\nwidget={version='1',optional=true}\n",
        ).is_err());
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "outer/member/Cargo.toml",
                "[package]\nname='member'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "outer/nested/Cargo.toml",
                "[workspace]\nmembers=['child']\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "outer/nested/child/Cargo.toml",
                "[package]\nname='child'\n",
            )
            .unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests);
        let failed = BTreeSet::from([PathBuf::from("outer/Cargo.toml")]);
        let failures = workspace
            .workspace_failures(&RustCargoConfiguration::default(), &failed, &mut || Ok(()))
            .unwrap();
        assert!(failures.affects_manifest(Path::new("outer/member/Cargo.toml")));
        assert!(!failures.affects_manifest(Path::new("outer/nested/child/Cargo.toml")));
    }

    #[test]
    fn rejected_explicit_owner_does_not_poison_independent_roots() {
        use super::*;
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "broken/member/Cargo.toml",
                "[package]\nname='bad'\nworkspace='..'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "healthy/Cargo.toml",
                "[workspace]\nmembers=['app']\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "healthy/app/Cargo.toml",
                "[package]\nname='good'\n",
            )
            .unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests);
        assert!(!workspace.root_members().1);
        let failures = workspace
            .workspace_failures(
                &RustCargoConfiguration::default(),
                &BTreeSet::from([PathBuf::from("broken/Cargo.toml")]),
                &mut || Ok(()),
            )
            .unwrap();
        assert!(failures.affects_manifest(Path::new("broken/member/Cargo.toml")));
        assert!(!failures.affects_manifest(Path::new("healthy/app/Cargo.toml")));
        let (roots, complete) = workspace.root_members_with_failures(&failures);
        assert!(complete);
        assert!(roots.contains_key(Path::new("healthy")));
        assert!(
            !workspace
                .root_members_with_failures(&RustSelectedWorkspaceFailures::default())
                .1
        );
    }

    #[test]
    fn reached_invalid_workspace_is_attributed_to_its_build_root() {
        use super::*;
        let manifests = vec![
            RustSelectedManifestMount::from_source("caller/Cargo.toml", "[package]\nname='caller'\n[workspace]\n[dependencies]\nbad={path='../bad'}\n").unwrap(),
            RustSelectedManifestMount::from_source("bad/Cargo.toml", "[package]\nname='bad'\n[workspace]\n[workspace.dependencies]\nwidget={}\n[dependencies]\nwidget={workspace=true}\n").unwrap(),
            RustSelectedManifestMount::from_source("healthy/Cargo.toml", "[package]\nname='healthy'\n[workspace]\n").unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests);
        let config = RustCargoConfiguration::default();
        let failures = workspace
            .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
            .unwrap();
        let closure = |root: &str| {
            workspace.reaching_manifests_with_failures(
                Path::new(root),
                &config,
                &failures,
                &mut |_| true,
                &mut || Ok(()),
            )
        };
        assert!(matches!(
            closure("caller"),
            Err(ReachingClosureFailure::InvalidWorkspace(_))
        ));
        assert!(closure("healthy").is_ok());
    }

    #[test]
    fn workspace_members_follow_path_declarations_not_registry_patches() {
        use super::*;
        let root = |extra: &str| {
            RustSelectedManifestMount::from_source(
                "ws/Cargo.toml",
                &format!(
                    "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget={{}}\n{extra}"
                ),
            )
            .unwrap()
        };
        let app = |dep: &str| {
            RustSelectedManifestMount::from_source(
                "ws/app/Cargo.toml",
                &format!("[package]\nname='app'\n[dependencies]\nfoo={dep}\n"),
            )
            .unwrap()
        };
        let bad = RustSelectedManifestMount::from_source(
            "ws/bad/Cargo.toml",
            "[package]\nname='foo'\nversion='1.0.0'\n[dependencies]\nwidget={workspace=true}\n",
        )
        .unwrap();
        let good = RustSelectedManifestMount::from_source(
            "ws/good/Cargo.toml",
            "[package]\nname='foo'\nversion='1.0.0'\n",
        )
        .unwrap();
        let config = |dir: &str| {
            RustCargoConfiguration::from_files([(
                PathBuf::from("ws/.cargo/config.toml"),
                crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                    format!("[patch.crates-io]\nfoo={{path='{dir}'}}\n").as_bytes(),
                )
                .unwrap(),
            )])
            .with_acquisition_complete(true)
        };
        let workspace = RustTargetConfigurationWorkspace::new(vec![
            root(""),
            app("'1'"),
            bad.clone(),
            good.clone(),
        ]);
        for dir in ["bad", "good"] {
            let cfg = config(dir);
            let members = workspace
                .invocation_members(Path::new("ws"), &cfg, &mut || Ok(()))
                .unwrap();
            assert_eq!(
                members,
                BTreeSet::from([PathBuf::from("ws/app/Cargo.toml")])
            );
            let failures = workspace
                .workspace_failures(&cfg, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(!failures.failed_roots().contains_key(Path::new("ws")));
            let reached = workspace.reaching_manifests_with_failures(
                Path::new("ws"),
                &cfg,
                &failures,
                &mut |_| true,
                &mut || Ok(()),
            );
            if dir == "bad" {
                assert!(matches!(
                    reached,
                    Err(ReachingClosureFailure::InvalidWorkspace(_))
                ));
            } else {
                assert!(reached.is_ok(), "{reached:?}");
            }
        }
        let workspace = RustTargetConfigurationWorkspace::new(vec![
            root("[patch.crates-io]\nfoo={path='bad'}\n"),
            app("'1'"),
            bad.clone(),
        ]);
        let cfg = RustCargoConfiguration::default().with_acquisition_complete(true);
        let members = workspace
            .invocation_members(Path::new("ws"), &cfg, &mut || Ok(()))
            .unwrap();
        assert!(!members.contains(Path::new("ws/bad/Cargo.toml")));
        let failures = workspace
            .workspace_failures(&cfg, &BTreeSet::new(), &mut || Ok(()))
            .unwrap();
        assert!(!failures.failed_roots().contains_key(Path::new("ws")));
        assert!(matches!(
            workspace.reaching_manifests_with_failures(
                Path::new("ws"),
                &cfg,
                &failures,
                &mut |_| true,
                &mut || Ok(()),
            ),
            Err(ReachingClosureFailure::InvalidWorkspace(_))
        ));
        for (manifest_dir, configured_dir, invalid) in
            [("bad", "good", false), ("good", "bad", true)]
        {
            let workspace = RustTargetConfigurationWorkspace::new(vec![
                root(&format!(
                    "[patch.crates-io]\nfoo={{path='{manifest_dir}'}}\n"
                )),
                app("'1'"),
                bad.clone(),
                good.clone(),
            ]);
            let cfg = config(configured_dir);
            let failures = workspace
                .workspace_failures(&cfg, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            let reached = workspace.reaching_manifests_with_failures(
                Path::new("ws"),
                &cfg,
                &failures,
                &mut |_| true,
                &mut || Ok(()),
            );
            assert_eq!(
                matches!(reached, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                invalid
            );
        }
        // Direct and inherited local paths do create implicit members,
        // including optional ones; their invalid declaration rejects the root.
        for (workspace_extra, dependency) in [
            ("", "{path='../bad',optional=true}"),
            ("foo={path='bad'}\n", "{workspace=true,optional=true}"),
        ] {
            let workspace = RustTargetConfigurationWorkspace::new(vec![
                root(workspace_extra),
                app(dependency),
                bad.clone(),
            ]);
            let cfg = RustCargoConfiguration::default();
            let members = workspace
                .invocation_members(Path::new("ws"), &cfg, &mut || Ok(()))
                .unwrap();
            assert!(members.contains(Path::new("ws/bad/Cargo.toml")));
            let failures = workspace
                .workspace_failures(&cfg, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(failures.failed_roots().contains_key(Path::new("ws")));
        }
    }

    #[test]
    fn acquired_patch_validity_scopes_broad_and_target_inventory() {
        use super::*;
        let manifests = vec![
            RustSelectedManifestMount::from_source("ws/Cargo.toml", "[workspace]\nresolver='2'\nmembers=['app','sibling']\n[workspace.dependencies]\nwidget={}\n[patch.crates-io]\nfoo={path='bad'}\n").unwrap(),
            RustSelectedManifestMount::from_source("ws/app/Cargo.toml", "[package]\nname='app'\n[dependencies]\nfoo='1'\n").unwrap(),
            RustSelectedManifestMount::from_source("ws/sibling/Cargo.toml", "[package]\nname='sibling'\n").unwrap(),
            RustSelectedManifestMount::from_source("ws/bad/Cargo.toml", "[package]\nname='foo'\nversion='1.0.0'\n[dependencies]\nwidget={workspace=true}\n").unwrap(),
            RustSelectedManifestMount::from_source("ws/good/Cargo.toml", "[package]\nname='foo'\nversion='1.0.0'\n").unwrap(),
            RustSelectedManifestMount::from_source("other/Cargo.toml", "[package]\nname='other'\n[workspace]\nresolver='2'\n").unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests.clone());
        let empty_failures = RustSelectedWorkspaceFailures::default();
        let config = |target: &str, acquired| {
            RustCargoConfiguration::from_files([(
                PathBuf::from("ws/.cargo/config.toml"),
                crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                    format!("[patch.crates-io]\nfoo={{path='{target}'}}\n").as_bytes(),
                )
                .unwrap(),
            )])
            .with_acquisition_complete(acquired)
        };
        let paths = BTreeSet::from([
            PathBuf::from("ws/app/src/lib.rs"),
            PathBuf::from("ws/sibling/src/lib.rs"),
            PathBuf::from("ws/bad/src/lib.rs"),
            PathBuf::from("ws/good/src/lib.rs"),
            PathBuf::from("other/src/lib.rs"),
        ]);
        let indexed = manifests
            .iter()
            .map(|mount| (mount.relative_path.clone(), mount.clone()))
            .collect();
        for (target, acquired, is_invalid, is_unknown) in [
            ("bad", true, true, false),
            ("good", true, false, false),
            ("bad", false, false, true),
        ] {
            let cfg = config(target, acquired);
            let error = workspace.validate_invocation(
                Path::new("ws"),
                &cfg,
                &empty_failures,
                &mut |_| true,
                &mut || Ok(()),
            );
            assert_eq!(
                matches!(
                    error.as_ref(),
                    Err(ReachingClosureFailure::InvalidWorkspace(_))
                ),
                is_invalid
            );
            assert_eq!(
                matches!(
                    error.as_ref(),
                    Err(ReachingClosureFailure::WorkspaceUncertain(_))
                ),
                is_unknown
            );
            let broad = super::super::broad_discovery::rust_broad_target_discovery_completeness_with_workspace_failures(
                &indexed, &paths, &cfg, &BTreeSet::new(), &empty_failures,
            );
            assert_eq!(
                broad[Path::new("ws/app/Cargo.toml")],
                !is_invalid && !is_unknown
            );
            assert_eq!(
                broad[Path::new("ws/sibling/Cargo.toml")],
                !is_invalid && !is_unknown
            );
            assert!(broad[Path::new("other/Cargo.toml")]);
            let targets = rust_crate_targets_with_workspace_failures(
                paths.iter().cloned().map(|path| (path, Oid::zero())),
                manifests.clone(),
                &cfg,
                &empty_failures,
            )
            .unwrap();
            let app = targets
                .iter()
                .find(|t| t.manifest_path == Path::new("ws/app/Cargo.toml"))
                .unwrap();
            assert_eq!(
                app.inventory_complete,
                !is_invalid && !is_unknown,
                "{app:?}"
            );
            if is_invalid || is_unknown {
                assert!(app.dependencies.is_empty());
            }
            let sibling = targets
                .iter()
                .find(|t| t.manifest_path == Path::new("ws/sibling/Cargo.toml"))
                .unwrap();
            assert_eq!(
                sibling.inventory_complete,
                !is_invalid && !is_unknown,
                "{sibling:?}"
            );
            let other = targets
                .iter()
                .find(|t| t.manifest_path == Path::new("other/Cargo.toml"))
                .unwrap();
            assert!(other.inventory_complete, "{other:?}");
        }
        let missing = RustTargetConfigurationWorkspace::new(
            manifests
                .into_iter()
                .filter(|m| m.relative_path != Path::new("ws/good/Cargo.toml"))
                .collect(),
        );
        assert!(matches!(
            missing.validate_invocation(
                Path::new("ws"),
                &config("good", true),
                &empty_failures,
                &mut |_| false,
                &mut || Ok(())
            ),
            Err(ReachingClosureFailure::Transient(_))
        ));
    }

    #[test]
    fn external_invalid_path_poison_is_invocation_scoped() {
        use super::*;
        for section in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "target.'cfg(unix)'.dependencies",
        ] {
            let manifests = vec![
                RustSelectedManifestMount::from_source("ws/Cargo.toml", "[workspace]\nresolver='2'\nmembers=['a','b']\n").unwrap(),
                RustSelectedManifestMount::from_source("ws/a/Cargo.toml", &format!("[package]\nname='a'\n[{section}]\nbad={{path='../../external/bad',optional=true}}\n")).unwrap(),
                RustSelectedManifestMount::from_source("ws/b/Cargo.toml", "[package]\nname='b'\n").unwrap(),
                RustSelectedManifestMount::from_source("external/Cargo.toml", "[workspace]\nresolver='2'\nmembers=['bad']\n[workspace.dependencies]\nwidget={}\n").unwrap(),
                RustSelectedManifestMount::from_source("external/bad/Cargo.toml", "[package]\nname='bad'\n[dependencies]\nwidget={workspace=true}\n").unwrap(),
                RustSelectedManifestMount::from_source("other/Cargo.toml", "[package]\nname='other'\n[workspace]\nresolver='2'\n").unwrap(),
            ];
            let ws = RustTargetConfigurationWorkspace::new(manifests.clone());
            let cfg = RustCargoConfiguration::default().with_acquisition_complete(true);
            let failures = ws
                .workspace_failures(&cfg, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            assert!(
                failures.affects_manifest(Path::new("ws/b/Cargo.toml")),
                "{section}"
            );
            assert!(
                !failures.affects_manifest(Path::new("other/Cargo.toml")),
                "{section}"
            );
            assert!(matches!(
                ws.validate_invocation(
                    Path::new("ws"),
                    &cfg,
                    &failures,
                    &mut |_| true,
                    &mut || Ok(())
                ),
                Err(ReachingClosureFailure::InvalidWorkspace(_))
            ));
            assert!(
                ws.validate_invocation(
                    Path::new("other"),
                    &cfg,
                    &failures,
                    &mut |_| true,
                    &mut || Ok(())
                )
                .is_ok()
            );
            let paths = BTreeSet::from([
                PathBuf::from("ws/a/src/lib.rs"),
                PathBuf::from("ws/b/src/lib.rs"),
                PathBuf::from("external/bad/src/lib.rs"),
                PathBuf::from("other/src/lib.rs"),
            ]);
            let indexed = manifests
                .iter()
                .map(|mount| (mount.relative_path.clone(), mount.clone()))
                .collect();
            let broad = super::super::broad_discovery::rust_broad_target_discovery_completeness_with_workspace_failures(&indexed, &paths, &cfg, &BTreeSet::new(), &failures);
            assert!(!broad[Path::new("ws/b/Cargo.toml")]);
            assert!(broad[Path::new("other/Cargo.toml")]);
            let targets = rust_crate_targets_with_workspace_failures(
                paths.into_iter().map(|p| (p, Oid::zero())),
                manifests,
                &cfg,
                &failures,
            )
            .unwrap();
            let sibling = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("ws/b/Cargo.toml"))
                .unwrap();
            assert!(
                !sibling.inventory_complete
                    && !sibling.features_complete
                    && sibling.dependencies.is_empty()
            );
            assert!(
                targets
                    .iter()
                    .find(|target| target.manifest_path == Path::new("other/Cargo.toml"))
                    .unwrap()
                    .inventory_complete
            );
        }
    }

    #[test]
    fn unknown_inherited_fields_do_not_hide_transitive_rejected_owner() {
        use super::*;
        for (workspace_extra, member_extra) in [
            (", extra_unknown='ignored'", ""),
            ("", ", extra_unknown='ignored'"),
            (", extra_unknown='ignored'", ", extra_unknown='ignored'"),
        ] {
            for rejected in [false, true] {
                let mut mounts = vec![
                    RustSelectedManifestMount::from_source("Cargo.toml", &format!("[workspace]\nmembers=['driver','sibling']\n[workspace.dependencies]\nbridge={{path='bridge'{workspace_extra}}}\n")).unwrap(),
                    RustSelectedManifestMount::from_source("driver/Cargo.toml", &format!("[package]\nname='driver'\n[dependencies]\nbridge={{workspace=true{member_extra}}}\n")).unwrap(),
                    RustSelectedManifestMount::from_source("sibling/Cargo.toml", "[package]\nname='sibling'\n").unwrap(),
                    RustSelectedManifestMount::from_source("bridge/Cargo.toml", "[package]\nname='bridge'\n[dependencies]\nleaf={path='../foreign'}\n").unwrap(),
                    RustSelectedManifestMount::from_source("healthy/Cargo.toml", "[package]\nname='healthy'\n[workspace]\n").unwrap(),
                ];
                let failed = if rejected {
                    BTreeSet::from([PathBuf::from("foreign/Cargo.toml")])
                } else {
                    mounts.push(
                        RustSelectedManifestMount::from_source(
                            "foreign/Cargo.toml",
                            "[package]\nname='leaf'\n[workspace]\n",
                        )
                        .unwrap(),
                    );
                    BTreeSet::new()
                };
                let workspace = RustTargetConfigurationWorkspace::new(mounts);
                let config = RustCargoConfiguration::default().with_acquisition_complete(true);
                let failures = workspace
                    .workspace_failures(&config, &failed, &mut || Ok(()))
                    .unwrap();
                assert_eq!(
                    failures.affects_manifest(Path::new("sibling/Cargo.toml")),
                    rejected
                );
                assert!(!failures.affects_manifest(Path::new("healthy/Cargo.toml")));
                let status = workspace.validate_invocation(
                    Path::new(""),
                    &config,
                    &failures,
                    &mut |_| false,
                    &mut || Ok(()),
                );
                if rejected {
                    assert!(matches!(
                        status,
                        Err(ReachingClosureFailure::InvalidWorkspace(_))
                    ));
                } else {
                    assert!(
                        matches!(&status, Err(ReachingClosureFailure::Deterministic(_))),
                        "{status:?}"
                    );
                }
                assert!(
                    workspace
                        .validate_invocation(
                            Path::new("healthy"),
                            &config,
                            &failures,
                            &mut |_| false,
                            &mut || Ok(())
                        )
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn unknown_patch_fields_keep_candidates_and_generic_incompleteness() {
        use super::*;
        for config_patch in [false, true] {
            for rejected in [false, true] {
                for preceding_invalid in [false, true] {
                    let preceding = if preceding_invalid {
                        "earlier={path=42}\n"
                    } else {
                        ""
                    };
                    let patch = format!(
                        "[patch.crates-io]\n{preceding}leaf={{path='leaf',extra_unknown='ignored'}}\n"
                    );
                    let root = if config_patch {
                        "[workspace]\nresolver='2'\nmembers=['driver','sibling']\n".to_owned()
                    } else {
                        format!("[workspace]\nresolver='2'\nmembers=['driver','sibling']\n{patch}")
                    };
                    let mut mounts = vec![
                        RustSelectedManifestMount::from_source("problem/Cargo.toml", &root)
                            .unwrap(),
                        RustSelectedManifestMount::from_source(
                            "problem/driver/Cargo.toml",
                            "[package]\nname='driver'\n",
                        )
                        .unwrap(),
                        RustSelectedManifestMount::from_source(
                            "problem/sibling/Cargo.toml",
                            "[package]\nname='sibling'\n",
                        )
                        .unwrap(),
                        RustSelectedManifestMount::from_source(
                            "healthy/Cargo.toml",
                            "[package]\nname='healthy'\n[workspace]\nresolver='2'\n",
                        )
                        .unwrap(),
                    ];
                    let failed = if rejected {
                        BTreeSet::from([PathBuf::from("problem/leaf/Cargo.toml")])
                    } else {
                        mounts.push(
                            RustSelectedManifestMount::from_source(
                                "problem/leaf/Cargo.toml",
                                "[package]\nname='leaf'\nversion='1.0.0'\n[workspace]\nresolver='2'\n",
                            )
                            .unwrap(),
                        );
                        BTreeSet::new()
                    };
                    let config = if config_patch {
                        RustCargoConfiguration::from_files([(
                            PathBuf::from("problem/.cargo/config.toml"),
                            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                                patch.as_bytes(),
                            )
                            .unwrap(),
                        )])
                    } else {
                        RustCargoConfiguration::default()
                    }
                    .with_acquisition_complete(true);
                    let workspace = RustTargetConfigurationWorkspace::new(mounts.clone());
                    let failures = workspace
                        .workspace_failures(&config, &failed, &mut || Ok(()))
                        .unwrap();
                    let status = workspace.validate_invocation(
                        Path::new("problem"),
                        &config,
                        &failures,
                        &mut |_| false,
                        &mut || Ok(()),
                    );
                    if rejected {
                        assert!(
                            matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                            "config={config_patch}: {status:?}"
                        );
                    } else {
                        assert!(
                            matches!(&status, Err(ReachingClosureFailure::Deterministic(_))),
                            "config={config_patch}: {status:?}"
                        );
                    }
                    if rejected {
                        let uncertain_config = config.clone().with_acquisition_complete(false);
                        let uncertain = workspace.validate_invocation(
                            Path::new("problem"),
                            &uncertain_config,
                            &failures,
                            &mut |_| false,
                            &mut || Ok(()),
                        );
                        assert!(
                            matches!(
                                &uncertain,
                                Err(ReachingClosureFailure::WorkspaceUncertain(_))
                            ),
                            "{uncertain:?}"
                        );
                        let targets = rust_crate_targets_with_workspace_failures(
                            [
                                "problem/driver/src/lib.rs",
                                "problem/sibling/src/lib.rs",
                                "healthy/src/lib.rs",
                            ]
                            .into_iter()
                            .map(|path| (PathBuf::from(path), Oid::zero())),
                            mounts,
                            &config,
                            &failures,
                        )
                        .unwrap();
                        let sibling = targets
                            .iter()
                            .find(|t| t.manifest_path == Path::new("problem/sibling/Cargo.toml"))
                            .unwrap();
                        assert!(
                            !sibling.inventory_complete && !sibling.features_complete,
                            "{sibling:?}"
                        );
                        let healthy = targets
                            .iter()
                            .find(|t| t.manifest_path == Path::new("healthy/Cargo.toml"))
                            .unwrap();
                        assert!(healthy.inventory_complete, "{healthy:?}");
                    }
                    assert!(
                        workspace
                            .validate_invocation(
                                Path::new("healthy"),
                                &config,
                                &failures,
                                &mut |_| false,
                                &mut || Ok(())
                            )
                            .is_ok()
                    );
                }
            }
        }
    }

    #[test]
    fn manifest_patch_alias_replaces_whole_table_for_invocation_and_routes() {
        use super::*;
        for reverse in [false, true] {
            for overlap in [false, true] {
                for invalid_effective in [false, true] {
                    let (discarded, effective) = if invalid_effective {
                        ("good", "bad")
                    } else {
                        ("bad", "good")
                    };
                    let discarded_name = if overlap { "widget" } else { "discarded" };
                    let effective_name = if overlap { "widget" } else { "effective" };
                    let first = format!(
                        "[patch.crates-io]\n{discarded_name}={{path='{discarded}',extra_unknown='ignored'}}\n"
                    );
                    let second = format!(
                        "[patch.'https://github.com/rust-lang/crates.io-index']\n{effective_name}={{path='{effective}'}}\n"
                    );
                    let patch = if reverse {
                        format!("{second}{first}")
                    } else {
                        format!("{first}{second}")
                    };
                    let mounts = vec![
                        RustSelectedManifestMount::from_source(
                            "problem/Cargo.toml",
                            &format!("[workspace]\nmembers=['app']\n{patch}"),
                        )
                        .unwrap(),
                        RustSelectedManifestMount::from_source(
                            "problem/app/Cargo.toml",
                            "[package]\nname='app'\n",
                        )
                        .unwrap(),
                        RustSelectedManifestMount::from_source(
                            "problem/good/Cargo.toml",
                            "[package]\nname='widget'\nversion='1.0.0'\n[workspace]\n",
                        )
                        .unwrap(),
                        RustSelectedManifestMount::from_source(
                            "healthy/Cargo.toml",
                            "[package]\nname='healthy'\n[workspace]\n",
                        )
                        .unwrap(),
                    ];
                    let documents = mounts
                        .iter()
                        .map(|mount| {
                            (
                                mount.relative_path.parent().unwrap().to_path_buf(),
                                mount.document.clone(),
                            )
                        })
                        .collect();
                    let workspace = RustTargetConfigurationWorkspace::new(mounts);
                    let config = RustCargoConfiguration::default().with_acquisition_complete(true);
                    let mut failures = RustSelectedWorkspaceFailures::default();
                    failures.intrinsic.insert(
                        PathBuf::from("problem/bad/Cargo.toml"),
                        "invalid fixture".into(),
                    );
                    let status = workspace.validate_invocation(
                        Path::new("problem"),
                        &config,
                        &failures,
                        &mut |_| false,
                        &mut || Ok(()),
                    );
                    if invalid_effective {
                        assert!(
                            matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                            "{status:?}"
                        );
                    } else {
                        assert!(status.is_ok(), "{status:?}");
                    }
                    assert!(
                        workspace
                            .validate_invocation(
                                Path::new("healthy"),
                                &config,
                                &failures,
                                &mut |_| false,
                                &mut || Ok(())
                            )
                            .is_ok()
                    );
                    let routes = crate::cargo_routes::cargo_dependency_patches(
                        Path::new("problem"),
                        "crates-io",
                        &documents,
                        &config,
                    );
                    assert_eq!(routes.len(), 1);
                    assert_eq!(routes[0].name, effective_name);
                    assert_eq!(routes[0].entry["path"].as_str(), Some(effective));
                    assert!(
                        !crate::cargo_config::RustCargoManifestPatchSelection::new(
                            documents.get(Path::new("problem")).unwrap().get("patch"),
                            "crates-io"
                        )
                        .unclassifiable()
                    );
                }
            }
        }
    }

    #[test]
    fn external_patch_paths_shadow_by_key_and_project_layers_win() {
        use super::*;
        for (home, local, extra_bad, expected) in [
            (Some("path"), None, false, "uncertain"),
            (None, None, false, "invalid"),
            (Some("path"), Some("good"), false, "valid"),
            (Some("path"), Some("bad"), false, "invalid"),
            (Some("path"), None, true, "invalid"),
            (Some("git"), Some("bad"), false, "uncertain"),
        ] {
            let extra = if extra_bad {
                "other={path='otherbad'}\n"
            } else {
                ""
            };
            let mounts = vec![
                RustSelectedManifestMount::from_source("problem/Cargo.toml", &format!("[workspace]\nmembers=['app']\n[patch.crates-io]\nwidget={{path='bad'}}\n{extra}")).unwrap(),
                RustSelectedManifestMount::from_source("problem/app/Cargo.toml", "[package]\nname='app'\n[dependencies]\nwidget='1'\n").unwrap(),
                RustSelectedManifestMount::from_source("problem/good/Cargo.toml", "[package]\nname='widget'\nversion='1.0.0'\n[workspace]\n").unwrap(),
                RustSelectedManifestMount::from_source("healthy/Cargo.toml", "[package]\nname='healthy'\n[workspace]\n").unwrap(),
            ];
            let documents = mounts
                .iter()
                .map(|mount| {
                    (
                        mount.relative_path.parent().unwrap().to_path_buf(),
                        mount.document.clone(),
                    )
                })
                .collect();
            let workspace = RustTargetConfigurationWorkspace::new(mounts);
            let local_files = local.map(|path| {
                (
                    PathBuf::from("problem/.cargo/config.toml"),
                    crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                        format!("[patch.crates-io]\nwidget={{path='{path}'}}\n").as_bytes(),
                    )
                    .unwrap(),
                )
            });
            let base = home.map(|kind| {
                let source = if kind == "git" {
                    "[patch.crates-io]\nwidget={git='https://example.com/repo'}\n"
                } else {
                    "[patch.crates-io]\nwidget={path='external'}\n"
                };
                (
                    PathBuf::from("cargo-home"),
                    crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                        source.as_bytes(),
                    )
                    .unwrap(),
                )
            });
            // This low-level construction retains the external document; the
            // production acquired/replayed view intentionally keeps only an
            // unresolved external-source flag and is less precise.
            let config = RustCargoConfiguration::from_files(local_files)
                .with_base_layers(base)
                .with_acquisition_complete(true);
            let mut failures = RustSelectedWorkspaceFailures::default();
            for path in ["problem/bad/Cargo.toml", "problem/otherbad/Cargo.toml"] {
                failures
                    .intrinsic
                    .insert(PathBuf::from(path), "invalid fixture".into());
            }
            let status = workspace.validate_invocation(
                Path::new("problem"),
                &config,
                &failures,
                &mut |_| false,
                &mut || Ok(()),
            );
            match expected {
                "valid" => assert!(status.is_ok(), "{status:?}"),
                "invalid" => assert!(
                    matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                    "{status:?}"
                ),
                _ => assert!(
                    matches!(&status, Err(ReachingClosureFailure::WorkspaceUncertain(_))),
                    "{status:?}"
                ),
            }
            let (patches, _) = crate::cargo_routes::cargo_dependency_patches_checked(
                Path::new("problem"),
                "crates-io",
                &documents,
                &config,
            );
            let widget = patches.iter().find(|patch| patch.name == "widget").unwrap();
            assert_eq!(widget.path_selected, local.is_some() || home.is_none());
            if home.is_some() && local.is_none() {
                assert_ne!(widget.base, Path::new("problem"));
            }
            let app = documents.get(Path::new("problem/app")).unwrap();
            let expected_paths = crate::cargo_routes::cargo_expected_dependency_patch_manifests(
                Path::new("problem/app"),
                app,
                "widget",
                &app.get("dependencies").unwrap()["widget"],
                &documents,
                &config,
            );
            if (home.is_some() && local.is_none()) || home == Some("git") {
                assert!(expected_paths.is_empty(), "{expected_paths:?}");
            } else {
                let name = local.unwrap_or("bad");
                assert_eq!(
                    expected_paths,
                    vec![PathBuf::from(format!("problem/{name}/Cargo.toml"))]
                );
            }
            if home.is_none() {
                assert!(
                    workspace
                        .validate_invocation(
                            Path::new("healthy"),
                            &config,
                            &failures,
                            &mut |_| false,
                            &mut || Ok(())
                        )
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn configured_patch_overrides_effective_manifest_alias() {
        use super::*;
        let mounts = vec![
            RustSelectedManifestMount::from_source("problem/Cargo.toml", "[workspace]\nmembers=['app']\n[patch.crates-io]\ndiscarded={path='bad'}\n[patch.'https://github.com/rust-lang/crates.io-index']\nwidget={path='bad'}\n").unwrap(),
            RustSelectedManifestMount::from_source("problem/app/Cargo.toml", "[package]\nname='app'\n").unwrap(),
            RustSelectedManifestMount::from_source("problem/good/Cargo.toml", "[package]\nname='widget'\nversion='1.0.0'\n[workspace]\n").unwrap(),
        ];
        let documents = mounts
            .iter()
            .map(|mount| {
                (
                    mount.relative_path.parent().unwrap().to_path_buf(),
                    mount.document.clone(),
                )
            })
            .collect();
        let workspace = RustTargetConfigurationWorkspace::new(mounts);
        let config = RustCargoConfiguration::from_files([(
            PathBuf::from("problem/.cargo/config.toml"),
            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                b"[patch.crates-io]\nwidget={path='good'}\n",
            )
            .unwrap(),
        )])
        .with_acquisition_complete(true);
        let mut failures = RustSelectedWorkspaceFailures::default();
        failures.intrinsic.insert(
            PathBuf::from("problem/bad/Cargo.toml"),
            "invalid fixture".into(),
        );
        let status = workspace.validate_invocation(
            Path::new("problem"),
            &config,
            &failures,
            &mut |_| false,
            &mut || Ok(()),
        );
        assert!(status.is_ok(), "{status:?}");
        let routes = crate::cargo_routes::cargo_dependency_patches(
            Path::new("problem"),
            "crates-io",
            &documents,
            &config,
        );
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].entry["path"].as_str(), Some("good"));
    }

    #[test]
    fn patch_source_alias_controls_effective_invocation_and_routes() {
        use super::*;
        // Cargo metadata loads only the configured patch for the two crates.io
        // spellings, in either order, but loads both for distinct sources.
        for (manifest_source, config_source, same) in [
            (
                "crates-io",
                "'https://github.com/rust-lang/crates.io-index'",
                true,
            ),
            (
                "'https://github.com/rust-lang/crates.io-index'",
                "crates-io",
                true,
            ),
            ("crates-io", "crates-io", true),
            ("crates-io", "'https://example.com/other-index'", false),
            ("crates-io", "'https://github.com/orgB/other'", false),
            (
                "crates-io",
                "'https://github.com/rust-lang/crates.io-index/'",
                false,
            ),
            (
                "crates-io",
                "'https://github.com/rust-lang/crates.io-index.git'",
                false,
            ),
            (
                "crates-io",
                "'https://github.com/Rust-Lang/crates.io-index'",
                false,
            ),
        ] {
            for bad_manifest in [false, true] {
                let (manifest_path, config_path) = if bad_manifest {
                    ("bad", "good")
                } else {
                    ("good", "bad")
                };
                let root = format!(
                    "[workspace]\nmembers=['app']\n[patch.{manifest_source}]\nwidget={{path='{manifest_path}'}}\n"
                );
                let mounts = vec![
                    RustSelectedManifestMount::from_source("problem/Cargo.toml", &root).unwrap(),
                    RustSelectedManifestMount::from_source(
                        "problem/app/Cargo.toml",
                        "[package]\nname='app'\n",
                    )
                    .unwrap(),
                    RustSelectedManifestMount::from_source(
                        "problem/good/Cargo.toml",
                        "[package]\nname='widget'\nversion='1.0.0'\n[workspace]\n",
                    )
                    .unwrap(),
                ];
                let documents = mounts
                    .iter()
                    .map(|mount| {
                        (
                            mount.relative_path.parent().unwrap().to_path_buf(),
                            mount.document.clone(),
                        )
                    })
                    .collect();
                let workspace = RustTargetConfigurationWorkspace::new(mounts);
                let config = RustCargoConfiguration::from_files([(
                    PathBuf::from("problem/.cargo/config.toml"),
                    crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                        format!("[patch.{config_source}]\nwidget={{path='{config_path}'}}\n")
                            .as_bytes(),
                    )
                    .unwrap(),
                )])
                .with_acquisition_complete(true);
                let mut failures = RustSelectedWorkspaceFailures::default();
                failures.intrinsic.insert(
                    PathBuf::from("problem/bad/Cargo.toml"),
                    "invalid fixture".into(),
                );
                let status = workspace.validate_invocation(
                    Path::new("problem"),
                    &config,
                    &failures,
                    &mut |_| false,
                    &mut || Ok(()),
                );
                if !same || !bad_manifest {
                    assert!(
                        matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                        "{manifest_source} {config_source} {status:?}"
                    );
                } else {
                    assert!(
                        status.is_ok(),
                        "{manifest_source} {config_source} {status:?}"
                    );
                }
                let patches = crate::cargo_routes::cargo_dependency_patches(
                    Path::new("problem"),
                    "crates-io",
                    &documents,
                    &config,
                );
                assert_eq!(patches.len(), 1);
                let expected = if same { config_path } else { manifest_path };
                assert_eq!(
                    patches[0].entry.get("path").and_then(toml::Value::as_str),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    fn unproved_patch_source_alias_keeps_invalid_candidate_uncertain() {
        use super::*;
        let workspace = RustTargetConfigurationWorkspace::new(vec![
            RustSelectedManifestMount::from_source(
                "problem/Cargo.toml",
                "[workspace]\nmembers=['app']\n[patch.crates-io]\nwidget={path='bad'}\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "problem/app/Cargo.toml",
                "[package]\nname='app'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "problem/good/Cargo.toml",
                "[package]\nname='widget'\n[workspace]\n",
            )
            .unwrap(),
        ]);
        let config = RustCargoConfiguration::from_files([(
            PathBuf::from("problem/.cargo/config.toml"),
            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                b"[patch.private-registry]\nwidget={path='good'}\n",
            )
            .unwrap(),
        )])
        .with_acquisition_complete(true);
        let mut failures = RustSelectedWorkspaceFailures::default();
        failures.intrinsic.insert(
            PathBuf::from("problem/bad/Cargo.toml"),
            "invalid fixture".into(),
        );
        let status = workspace.validate_invocation(
            Path::new("problem"),
            &config,
            &failures,
            &mut |_| false,
            &mut || Ok(()),
        );
        assert!(
            matches!(&status, Err(ReachingClosureFailure::WorkspaceUncertain(_))),
            "{status:?}"
        );
    }

    #[test]
    fn unclassifiable_config_patch_does_not_prove_manifest_patch_selection() {
        use super::*;
        for direct in [false, true] {
            let member = if direct {
                "[package]\nname='driver'\n[dependencies]\nleaf={path='../leaf'}\n"
            } else {
                "[package]\nname='driver'\n"
            };
            let workspace = RustTargetConfigurationWorkspace::new(vec![
                RustSelectedManifestMount::from_source(
                    "problem/Cargo.toml",
                    "[workspace]\nmembers=['driver']\n[patch.crates-io]\nleaf={path='leaf'}\n",
                )
                .unwrap(),
                RustSelectedManifestMount::from_source("problem/driver/Cargo.toml", member)
                    .unwrap(),
                RustSelectedManifestMount::from_source(
                    "healthy/Cargo.toml",
                    "[package]\nname='healthy'\n[workspace]\n",
                )
                .unwrap(),
            ]);
            let config = RustCargoConfiguration::from_files([(
                PathBuf::from("problem/.cargo/config.toml"),
                crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                    b"[patch.crates-io]\nleaf='unclassifiable'\n",
                )
                .unwrap(),
            )])
            .with_acquisition_complete(true);
            let mut failures = RustSelectedWorkspaceFailures::default();
            failures.intrinsic.insert(
                PathBuf::from("problem/leaf/Cargo.toml"),
                "rejected fixture".into(),
            );
            let status = workspace.validate_invocation(
                Path::new("problem"),
                &config,
                &failures,
                &mut |_| false,
                &mut || Ok(()),
            );
            if direct {
                assert!(
                    matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                    "{status:?}"
                );
            } else {
                assert!(
                    matches!(&status, Err(ReachingClosureFailure::WorkspaceUncertain(_))),
                    "{status:?}"
                );
            }
            assert!(
                workspace
                    .validate_invocation(
                        Path::new("healthy"),
                        &config,
                        &failures,
                        &mut |_| false,
                        &mut || Ok(()),
                    )
                    .is_ok()
            );
        }
    }

    #[test]
    fn known_direct_path_overrides_uncertain_bad_patch() {
        use super::*;
        let mounts = vec![
            RustSelectedManifestMount::from_source("problem/Cargo.toml", "[workspace]\nmembers=['driver']\n[patch.crates-io]\nleaf={path='leaf',extra_unknown='ignored'}\n").unwrap(),
            RustSelectedManifestMount::from_source("problem/driver/Cargo.toml", "[package]\nname='driver'\n[dependencies]\nleaf={path='../leaf'}\n").unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(mounts);
        let mut failures = RustSelectedWorkspaceFailures::default();
        failures.intrinsic.insert(
            PathBuf::from("problem/leaf/Cargo.toml"),
            "rejected fixture".into(),
        );
        let status = workspace.validate_invocation(
            Path::new("problem"),
            &RustCargoConfiguration::default(),
            &failures,
            &mut |_| false,
            &mut || Ok(()),
        );
        assert!(
            matches!(&status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
            "{status:?}"
        );
    }

    #[test]
    fn generic_unavailable_path_does_not_mask_later_invalid_workspace() {
        use super::*;
        let manifests = vec![
            RustSelectedManifestMount::from_source("ws/Cargo.toml", "[workspace]\nmembers=['a','b']\n").unwrap(),
            RustSelectedManifestMount::from_source("ws/a/Cargo.toml", "[package]\nname='a'\n[dependencies]\nunknown={path='../missing'}\nbad={path='../../external/bad'}\n").unwrap(),
            RustSelectedManifestMount::from_source("ws/b/Cargo.toml", "[package]\nname='b'\n").unwrap(),
            RustSelectedManifestMount::from_source("external/Cargo.toml", "[workspace]\nmembers=['bad']\n[workspace.dependencies]\nwidget={}\n").unwrap(),
            RustSelectedManifestMount::from_source("external/bad/Cargo.toml", "[package]\nname='bad'\n[dependencies]\nwidget={workspace=true}\n").unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests);
        let config = RustCargoConfiguration::default().with_acquisition_complete(true);
        let result = workspace.validate_invocation(
            Path::new("ws"),
            &config,
            &RustSelectedWorkspaceFailures::default(),
            &mut |_| false,
            &mut || Ok(()),
        );
        assert!(
            matches!(result, Err(ReachingClosureFailure::InvalidWorkspace(_))),
            "{result:?}"
        );
    }

    #[test]
    fn invocation_owner_keeps_excluded_literal_member_with_workspace() {
        use super::*;
        for (members, expected) in [
            ("['app']", ""),
            ("['./app']", ""),
            ("['a*','app']", ""),
            ("['a*']", "app"),
            ("[]", "app"),
        ] {
            let root = format!("[workspace]\nmembers={members}\nexclude=['app']\n");
            let workspace = RustTargetConfigurationWorkspace::new(vec![
                RustSelectedManifestMount::from_source("Cargo.toml", &root).unwrap(),
                RustSelectedManifestMount::from_source("app/Cargo.toml", "[package]\nname='app'\n")
                    .unwrap(),
            ]);
            assert_eq!(
                workspace
                    .invocation_owner(
                        Path::new("app/Cargo.toml"),
                        &RustSelectedWorkspaceFailures::default()
                    )
                    .as_deref(),
                Some(Path::new(expected)),
                "{members}"
            );
        }
    }

    #[test]
    fn failed_member_attribution_checks_cancellation_inside_nested_scans() {
        use super::*;
        for scan in ["failed", "members", "exclude"] {
            let many = (0..128)
                .map(|n| format!("'not_present_{n}'"))
                .collect::<Vec<_>>()
                .join(",");
            let members = if scan == "members" {
                many.as_str()
            } else {
                "'other'"
            };
            let excludes = if scan == "exclude" { many.as_str() } else { "" };
            let root = format!("[workspace]\nmembers=[{members}]\nexclude=[{excludes}]\n");
            let mount = RustSelectedManifestMount::from_source("ws/Cargo.toml", &root).unwrap();
            let manifests = BTreeMap::from([(PathBuf::from("ws/Cargo.toml"), mount)]);
            let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
            let roots = BTreeMap::from([(PathBuf::from("ws"), BTreeSet::new())]);
            let failed = if scan == "failed" {
                (0..128)
                    .map(|n| PathBuf::from(format!("ws/missing_{n}/Cargo.toml")))
                    .collect()
            } else {
                BTreeSet::from([PathBuf::from("ws/missing/Cargo.toml")])
            };
            let mut checks = 0;
            let result = workspace_failures_from_inputs(
                Path::new(""),
                &manifests,
                &documents,
                &roots,
                &RustCargoConfiguration::default(),
                &failed,
                &mut || {
                    checks += 1;
                    if checks == 32 {
                        Err("cancelled attribution".into())
                    } else {
                        Ok(())
                    }
                },
            );
            assert!(
                matches!(result, Err(ref error) if error == "cancelled attribution"),
                "scan={scan}, checks={checks}"
            );
            assert_eq!(checks, 32, "{scan}");
        }
    }

    #[test]
    fn invocation_owner_respects_exclusions_and_rejected_boundaries() {
        use super::*;
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "ws/Cargo.toml",
                "[workspace]\nexclude=['excluded']\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "ws/excluded/Cargo.toml",
                "[package]\nname='excluded'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "outer/member/Cargo.toml",
                "[package]\nname='member'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "outer/nested/Cargo.toml",
                "[workspace]\nmembers=['app']\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "outer/nested/app/Cargo.toml",
                "[package]\nname='nested'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "explicit/member/Cargo.toml",
                "[package]\nname='explicit'\nworkspace='..'\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "missing/member/Cargo.toml",
                "[package]\nname='missing'\nworkspace='../absent'\n",
            )
            .unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests);
        let failed = BTreeSet::from([
            PathBuf::from("outer/Cargo.toml"),
            PathBuf::from("explicit/Cargo.toml"),
        ]);
        let failures = workspace
            .workspace_failures(&RustCargoConfiguration::default(), &failed, &mut || Ok(()))
            .unwrap();
        for (manifest, expected) in [
            ("ws/excluded/Cargo.toml", Some("ws/excluded")),
            ("outer/member/Cargo.toml", Some("outer")),
            ("outer/nested/app/Cargo.toml", Some("outer/nested")),
            ("explicit/member/Cargo.toml", Some("explicit")),
            ("missing/member/Cargo.toml", None),
        ] {
            assert_eq!(
                workspace
                    .invocation_owner(Path::new(manifest), &failures)
                    .as_deref(),
                expected.map(Path::new),
                "{manifest}"
            );
        }
    }

    #[test]
    fn independent_invocations_ignore_failed_siblings_and_external_dev_edges() {
        use super::*;
        for (foreign, consumer) in [("a_foreign", "z_consumer"), ("z_foreign", "a_consumer")] {
            for (label, valid_dependencies, caller_valid) in [
                ("sibling only", "", true),
                (
                    "external dev path",
                    "[dev-dependencies]\nbad={path='../bad'}\n",
                    true,
                ),
                (
                    "external target dev path",
                    "[target.'cfg(unix)'.dev-dependencies]\nbad={path='../bad'}\n",
                    true,
                ),
                (
                    "external normal path",
                    "[dependencies]\nbad={path='../bad'}\n",
                    false,
                ),
                (
                    "intrinsic inherited dev",
                    "[dev-dependencies]\nwidget={workspace=true}\n",
                    false,
                ),
            ] {
                let make = |path: String, contents: &str| {
                    RustSelectedManifestMount::from_source(path, contents).unwrap()
                };
                let manifests = vec![
                    make(
                        format!("{consumer}/Cargo.toml"),
                        &format!(
                            "[package]\nname='consumer'\n[workspace]\n[dependencies]\nvalid={{path='../{foreign}/valid'}}\n"
                        ),
                    ),
                    make(
                        format!("{foreign}/Cargo.toml"),
                        "[workspace]\nmembers=['valid','broken']\n[workspace.dependencies]\nwidget={}\n",
                    ),
                    make(
                        format!("{foreign}/valid/Cargo.toml"),
                        &format!("[package]\nname='valid'\n{valid_dependencies}"),
                    ),
                    make(
                        format!("{foreign}/broken/Cargo.toml"),
                        "[package]\nname='broken'\n[dependencies]\nwidget={workspace=true}\n",
                    ),
                    make(
                        format!("{foreign}/bad/Cargo.toml"),
                        "[package]\nname='bad'\n[dependencies]\nwidget={workspace=true}\n",
                    ),
                    make(
                        "independent/Cargo.toml".to_owned(),
                        "[package]\nname='independent'\n[workspace]\n",
                    ),
                ];
                let workspace = RustTargetConfigurationWorkspace::new(manifests);
                let config = RustCargoConfiguration::default().with_acquisition_complete(true);
                let failures = workspace
                    .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                    .unwrap();
                let valid_path = PathBuf::from(format!("{foreign}/valid/Cargo.toml"));
                assert!(
                    failures.failed_roots().contains_key(Path::new(foreign)),
                    "{foreign} {label}"
                );
                assert!(failures.affects_manifest(&valid_path), "{foreign} {label}");
                assert_eq!(
                    failures.intrinsic_error_for_manifest(&valid_path).is_none(),
                    label != "intrinsic inherited dev",
                    "{foreign} {label}"
                );
                assert_eq!(
                    !failures.failed_roots().contains_key(Path::new(consumer)),
                    caller_valid,
                    "{foreign} {label}"
                );
                let reached = workspace.validate_invocation(
                    Path::new(consumer),
                    &config,
                    &failures,
                    &mut |_| true,
                    &mut || Ok(()),
                );
                assert_eq!(
                    reached.is_ok(),
                    caller_valid,
                    "{foreign} {label}: {reached:?}"
                );
                if let Ok(reached) = reached {
                    assert!(reached.contains(&valid_path));
                    assert!(
                        !reached.contains(Path::new(&format!("{foreign}/bad/Cargo.toml"))),
                        "{foreign} {label}"
                    );
                }
                assert!(
                    workspace
                        .validate_invocation(
                            Path::new("independent"),
                            &config,
                            &failures,
                            &mut |_| true,
                            &mut || Ok(())
                        )
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn rejected_path_dependency_is_not_an_absent_selected_package() {
        use super::*;
        use std::cell::Cell;
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "caller/Cargo.toml",
                "[package]\nname='caller'\n[workspace]\nresolver='2'\n[dependencies]\nbad={path='../bad'}\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "healthy/Cargo.toml",
                "[package]\nname='healthy'\n[workspace]\nresolver='2'\n",
            )
            .unwrap(),
        ];
        let workspace = RustTargetConfigurationWorkspace::new(manifests.clone());
        let config = RustCargoConfiguration::default();
        let failures = workspace
            .workspace_failures(
                &config,
                &BTreeSet::from([PathBuf::from("bad/Cargo.toml")]),
                &mut || Ok(()),
            )
            .unwrap();
        let probed = Cell::new(false);
        let result = workspace.reaching_manifests_with_failures(
            Path::new("caller"),
            &config,
            &failures,
            &mut |_| {
                probed.set(true);
                true
            },
            &mut || Ok(()),
        );
        assert!(matches!(
            result,
            Err(ReachingClosureFailure::InvalidWorkspace(_))
        ));
        assert!(!probed.get(), "a rejected manifest is not an absence proof");
        assert!(
            workspace
                .reaching_manifests_with_failures(
                    Path::new("healthy"),
                    &config,
                    &failures,
                    &mut |_| false,
                    &mut || Ok(()),
                )
                .is_ok()
        );

        let unknown = RustSelectedWorkspaceFailures::default();
        assert!(
            workspace
                .reaching_manifests_with_failures(
                    Path::new("caller"),
                    &config,
                    &unknown,
                    &mut |_| true,
                    &mut || Ok(()),
                )
                .is_ok()
        );
        assert!(matches!(
            workspace.reaching_manifests_with_failures(
                Path::new("caller"),
                &config,
                &unknown,
                &mut |_| false,
                &mut || Ok(()),
            ),
            Err(ReachingClosureFailure::Transient(_))
        ));

        let paths = BTreeSet::from([
            PathBuf::from("caller/src/lib.rs"),
            PathBuf::from("healthy/src/lib.rs"),
        ]);
        let indexed = manifests
            .iter()
            .map(|mount| (mount.relative_path.clone(), mount.clone()))
            .collect();
        let complete = super::super::broad_discovery::rust_broad_target_discovery_completeness_with_workspace_failures(
            &indexed, &paths, &config, &BTreeSet::new(), &failures,
        );
        assert!(!complete[Path::new("caller/Cargo.toml")]);
        assert!(complete[Path::new("healthy/Cargo.toml")]);
        let targets = rust_crate_targets_with_workspace_failures(
            paths.into_iter().map(|path| (path, Oid::zero())),
            manifests,
            &config,
            &failures,
        )
        .unwrap();
        let caller = targets
            .iter()
            .find(|target| target.manifest_path == Path::new("caller/Cargo.toml"))
            .unwrap();
        assert!(
            !caller.inventory_complete
                && !caller.features_complete
                && caller.dependencies.is_empty()
        );
        let healthy = targets
            .iter()
            .find(|target| target.manifest_path == Path::new("healthy/Cargo.toml"))
            .unwrap();
        assert!(healthy.inventory_complete, "{healthy:?}");
    }

    #[test]
    fn inherited_default_features_follow_consuming_workspace_edition() {
        use super::*;
        for (edition, expected) in [("2021", true), ("2024", false)] {
            let manifests = vec![
                RustSelectedManifestMount::from_source("Cargo.toml", &format!("[workspace]\nmembers=['a']\nexclude=['b']\n[workspace.package]\nedition='{edition}'\n[workspace.dependencies]\nb={{path='b'}}\n")).unwrap(),
                RustSelectedManifestMount::from_source("a/Cargo.toml", "[package]\nname='a'\nedition.workspace=true\n[dependencies]\nb={workspace=true,default-features=false}\n").unwrap(),
                RustSelectedManifestMount::from_source("b/Cargo.toml", "[package]\nname='b'\nedition='2021'\n[features]\ndefault=['std']\nstd=[]\n").unwrap(),
            ];
            let targets = rust_crate_targets(
                ["a/src/lib.rs", "b/src/lib.rs"]
                    .into_iter()
                    .map(|p| (PathBuf::from(p), Oid::zero())),
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let b = targets.iter().find(|target| target.name == "b").unwrap();
            assert_eq!(
                b.features.contains("std"),
                expected,
                "{edition}: {targets:?}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17095: a missing contained workspace remains a partial item and cannot poison healthy siblings"
    )]
    fn unavailable_workspace_keeps_partial_inventory_and_healthy_sibling() {
        use super::*;
        let config = RustCargoConfiguration::from_files([(
            PathBuf::from(".cargo/config.toml"),
            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                b"[build]\nrustflags=['--cfg','decoy_root']\n",
            )
            .unwrap(),
        )]);
        for (pointer, location) in [("'../missing'", "missing"), ("false", "bad")] {
            let manifests = vec![
                RustSelectedManifestMount::from_source(
                    "Cargo.toml",
                    "[workspace]\nmembers=['bad','good']\n",
                )
                .unwrap(),
                RustSelectedManifestMount::from_source(
                    "bad/Cargo.toml",
                    &format!("[package]\nname='bad'\nedition='2021'\nworkspace={pointer}\n"),
                )
                .unwrap(),
                RustSelectedManifestMount::from_source(
                    "good/Cargo.toml",
                    "[package]\nname='good'\nedition='2021'\n",
                )
                .unwrap(),
            ];
            let targets = rust_crate_targets(
                ["bad/src/lib.rs", "good/src/lib.rs"]
                    .into_iter()
                    .map(|p| (PathBuf::from(p), Oid::zero())),
                manifests,
                &config,
            )
            .unwrap();
            let bad = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("bad/Cargo.toml"))
                .unwrap();
            assert_eq!(bad.configuration_directory, Path::new(location));
            assert!(!bad.inventory_complete && bad.inventory_error.is_some());
            assert!(!bad.features_complete && bad.extern_prelude_open);
            assert!(!bad.cfg_atoms.contains("decoy_root"));
            assert_eq!(
                bad.compile,
                crate::cargo_config::RustCompileContext::Unavailable
            );
            let good = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("good/Cargo.toml"))
                .unwrap();
            assert!(good.cfg_atoms.contains("decoy_root"));
        }
    }

    /// Which crates another workspace's `--extern` opens, by the edge that
    /// reaches them. `cargo check -v` passes the flags along each of these.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14969: a dependent workspace's --extern left its path dependency's premise closed"
    )]
    fn dependent_workspace_extern_opens_exactly_the_crates_it_builds() {
        use super::*;
        use crate::cargo_config::RustCargoConfigDocument;
        let document =
            |source: &str| RustCargoConfigDocument::from_source_bytes(source.as_bytes()).unwrap();
        let configured = |directory: &str, source: &str| {
            RustCargoConfiguration::from_files([(
                PathBuf::from(format!("{directory}/.cargo/config.toml")),
                document(source),
            )])
            .with_acquisition_complete(true)
        };
        fn closed(config: &RustCargoConfiguration, manifests: &[(&str, &str)]) -> Vec<String> {
            let targets = rust_crate_targets(
                manifests
                    .iter()
                    .map(|(name, _)| (PathBuf::from(format!("{name}/src/lib.rs")), Oid::zero())),
                manifests
                    .iter()
                    .map(|(name, tables)| {
                        RustSelectedManifestMount::from_source(
                            format!("{name}/Cargo.toml"),
                            &format!(
                                "[package]\nname='{}'\nversion='0.1.0'\n{tables}",
                                name.replace('/', "_")
                            ),
                        )
                        .unwrap()
                    })
                    .collect(),
                config,
            )
            .unwrap();
            assert_eq!(targets.len(), manifests.len());
            targets
                .into_iter()
                .filter(|target| !target.extern_prelude_open)
                .map(|target| target.name)
                .collect()
        }
        const FLAGS: &str = "[target.'cfg(unix)']\nrustflags=['--extern','alloc=x']\n";
        let manifests = [
            (
                "a",
                "[dependencies]\nnormal={path='../normal'}\noptional={path='../optional',optional=true}\nregistry='1'\n\
                 [build-dependencies]\nbuilding={path='../building'}\n\
                 [dev-dependencies]\ntesting={path='../testing'}\n\
                 [target.'cfg(windows)'.dependencies]\nplatform={path='../platform'}\n\
                 [patch.crates-io]\nregistry={path='../registry'}\n",
            ),
            (
                "normal",
                "[dependencies]\ndeep={path='../deep'}\n[dev-dependencies]\nuntested={path='../untested'}\n",
            ),
            ("deep", "[dev-dependencies]\na={path='../a'}\n"),
            ("optional", ""),
            ("building", ""),
            ("testing", ""),
            ("platform", ""),
            ("registry", ""),
            ("untested", ""),
            ("consumer", "[dependencies]\na={path='../a'}\n"),
        ];
        assert_eq!(
            closed(&configured("a", FLAGS), &manifests),
            ["consumer", "untested"]
        );
        // Cargo started in the member directory reads the member's flags too.
        let member = [
            ("w", "[workspace]\nmembers=['m']\n"),
            ("w/m", "[dependencies]\nb={path='../../b'}\nc='1'\n"),
            ("b", ""),
            ("c", ""),
        ];
        assert_eq!(closed(&configured("w/m", FLAGS), &member), ["c"]);
        // These can hand a build a package that no manifest names.
        let patched = format!("{FLAGS}[patch.crates-io]\nc={{path='../../c'}}\n");
        assert!(closed(&configured("w/m", &patched), &member).is_empty());
        let unnamed = [("a", "[dependencies]\nb='1'\n"), ("b", "")];
        assert_eq!(closed(&configured("a", FLAGS), &unnamed), ["b"]);
        let overridden = format!("paths=['../b']\n{FLAGS}");
        assert!(closed(&configured("a", &overridden), &unnamed).is_empty());
        let vendored = format!("{FLAGS}[source.crates-io]\nreplace-with='vendored'\n");
        assert!(closed(&configured("a", &vendored), &unnamed).is_empty());
        let replaced = format!("[replace]\n'b:0.1.0'={{path='../b'}}\n{FLAGS}");
        assert!(closed(&configured("a", &replaced), &unnamed).is_empty());
        let unclassified = format!("[unclassified]\nkey=true\n{FLAGS}");
        assert!(closed(&configured("a", &unclassified), &unnamed).is_empty());
        let unread = format!("include=['more.toml']\n{FLAGS}");
        assert!(closed(&configured("a", &unread), &unnamed).is_empty());
        for hidden in [
            "[dependencies]\nb='1'\n[replace]\n'b:0.1.0'={path='../b'}\n",
            "[dev_dependencies]\nb={path='../b'}\n",
            "[target.'cfg(unix)'.build_dependencies]\nb={path='../b'}\n",
            "workspace='../unselected'\n[dependencies]\nb={path='../b'}\n",
        ] {
            let manifests = [("a", hidden), ("b", "")];
            assert!(closed(&configured("other", FLAGS), &manifests).contains(&"b".to_owned()));
            assert!(
                closed(&configured("a", FLAGS), &manifests).is_empty(),
                "{hidden}"
            );
        }
        // `lib` is built by a package that feature unification leaves out of `w`,
        // or by a build that such a package may join.
        let lib = "[dependencies]\nlib={path='../lib'}\n";
        let nested = "[dependencies]\nlib={path='../../lib'}\n";
        for (workspace, member, tables, flags) in [
            ("exclude=['m']", "w/m", nested, "w/m"),
            ("exclude=['m']", "w/m", nested, "w"),
            ("members=['m']\nexclude=['m']", "w/m", nested, "w"),
            ("members=['../m']", "m", lib, "w"),
            ("members=['../m']", "m", lib, "m"),
            ("members=['../m','absent']", "m", "", "w"),
        ] {
            let pointer = if member == "m" {
                "workspace='../w'\n"
            } else {
                ""
            };
            let manifests = [
                ("w", format!("[workspace]\n{workspace}\n")),
                (member, format!("{pointer}{tables}")),
                ("lib", String::new()),
            ];
            let manifests = manifests
                .each_ref()
                .map(|(name, text)| (*name, text.as_str()));
            assert!(
                closed(&configured(flags, FLAGS), &manifests).is_empty(),
                "{workspace} {flags}"
            );
        }
        // An excluded package elsewhere does not hide a build of `a`.
        let elsewhere = [
            ("a", "[dependencies]\nb={path='../b'}\n"),
            ("b", ""),
            ("w", "[workspace]\nexclude=['m']\n"),
            ("w/m", nested),
            ("lib", ""),
        ];
        assert_eq!(
            closed(&configured("a", FLAGS), &elsewhere),
            ["lib", "w", "w_m"]
        );
        // The recorded view keeps no text of a configuration outside the project.
        for (external, expected) in [("", &["b"][..]), ("paths=['/b']\n", &[])] {
            let read = configured("a", FLAGS)
                .with_base_layers([(PathBuf::from("cargo-home"), document(external))]);
            let mut view = crate::cargo_config::acquired::RustCargoAcquiredConfigView {
                complete: true,
                ..Default::default()
            };
            for owner in ["a", "b"].map(PathBuf::from) {
                let facts = read.acquired_owner_facts(&owner, owner.clone(), Vec::new());
                view.owners.insert(owner, facts);
            }
            let recorded = RustCargoConfiguration::from_acquired_view(&view, std::iter::empty());
            assert_eq!(closed(&recorded, &unnamed), expected, "{external}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17095: invalid package.workspace must not select a member or ancestor as configuration authority"
    )]
    fn configuration_refuses_unavailable_workspace_authority() {
        use super::*;

        let config = RustCargoConfiguration::default();
        for pointer in ["'../..'", "'../missing'", "false"] {
            let manifests = vec![
                RustSelectedManifestMount::from_source(
                    "Cargo.toml",
                    "[workspace]\nmembers=['app']\n",
                )
                .unwrap(),
                RustSelectedManifestMount::from_source(
                    "app/Cargo.toml",
                    &format!("[package]\nname='app'\nedition='2021'\nworkspace={pointer}\n"),
                )
                .unwrap(),
            ];
            let path = Path::new("app/Cargo.toml");
            assert!(rust_target_configuration_directory(path, &manifests).is_err());
            assert!(
                rust_target_configuration_before_preparation(
                    path,
                    RustCallerTargetKind::Library,
                    manifests.clone(),
                    &config
                )
                .is_err()
            );
            let mut workspace = RustTargetConfigurationWorkspace::new(manifests);
            assert!(workspace.directory(path).is_err());
            assert!(
                workspace
                    .configuration(path, RustCallerTargetKind::Library, &config, &mut || Ok(()))
                    .is_err()
            );
            assert!(
                workspace
                    .configuration_for_build_root(
                        path,
                        RustCallerTargetKind::Library,
                        Path::new(""),
                        &config,
                        None,
                        None,
                        &mut || Ok(())
                    )
                    .is_err()
            );
        }

        let manifests = vec![
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nmembers=['app']\n")
                .unwrap(),
            RustSelectedManifestMount::from_source(
                "app/Cargo.toml",
                "[package]\nname='app'\nedition='2021'\nworkspace='..'\n",
            )
            .unwrap(),
        ];
        let path = Path::new("app/Cargo.toml");
        assert_eq!(
            rust_target_configuration_directory(path, &manifests).unwrap(),
            PathBuf::new()
        );
        assert!(
            rust_target_configuration(path, RustCallerTargetKind::Library, manifests, &config)
                .is_ok()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: projects without an exact-absence authority cannot certify missing paths"
    )]
    fn default_project_absence_probe_stays_unknown() {
        use super::*;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, Project, ProjectPathAbsence};
        let root = tempfile::tempdir().unwrap();
        let project = FileSetProject::new(root.path().to_path_buf(), Vec::<PathBuf>::new());
        assert_eq!(
            project.probe_exact_path_absence(Path::new("missing")),
            ProjectPathAbsence::PresentOrUnproven
        );
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='missing'}\n",
        )
        .unwrap();
        let workspace = RustTargetConfigurationWorkspace::new(vec![manifest]);
        let answer = workspace.reaching_manifests(
            Path::new(""),
            &RustCargoConfiguration::default(),
            &mut |path| project.probe_exact_path_absence(path) == ProjectPathAbsence::ProvenAbsent,
            &mut || Ok(()),
        );
        assert!(answer.is_err());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: independent build roots must not each prepare every manifest"
    )]
    fn independent_roots_prepare_only_their_own_feature_closures() {
        use super::*;
        let manifests: Vec<_> = (0..8)
            .map(|i| {
                RustSelectedManifestMount::from_source(
                    format!("p{i}/Cargo.toml"),
                    &format!("[package]\nname='p{i}'\nversion='0.1.0'\n[features]\nx=[]\n"),
                )
                .unwrap()
            })
            .collect();
        let mut workspace = RustTargetConfigurationWorkspace::new(manifests);
        let config = RustCargoConfiguration::default();
        for i in 0..8 {
            let directory = PathBuf::from(format!("p{i}"));
            workspace
                .configuration_for_build_root(
                    &directory.join("Cargo.toml"),
                    RustCallerTargetKind::Library,
                    &directory,
                    &config,
                    None,
                    None,
                    &mut || Ok(()),
                )
                .unwrap();
            assert_eq!(workspace.features[&directory].0.len(), 1);
            assert!(
                workspace.features[&directory]
                    .0
                    .contains_key(&directory.join("Cargo.toml"))
            );
        }
        assert_eq!(workspace.features.len(), 8);
    }
    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: absent path proofs must refuse symlinks and change when the directory appears"
    )]
    fn closure_absence_probes_refuse_symlinks_and_refresh() {
        use super::*;
        use brokk_bifrost_core::analyzer::project::{
            FilesystemProject, Project, ProjectPathAbsence,
        };
        let temp = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("a")).unwrap();
        let project = FilesystemProject::new(temp.path()).unwrap();
        let manifest = RustSelectedManifestMount::from_source(
            "a/Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='../b'}\n",
        )
        .unwrap();
        let mut workspace = RustTargetConfigurationWorkspace::new(vec![manifest.clone()]);
        let config = RustCargoConfiguration::default();
        let mut probe =
            |p: &Path| project.probe_exact_path_absence(p) == ProjectPathAbsence::ProvenAbsent;
        assert!(
            workspace
                .reaching_manifests(Path::new("a"), &config, &mut probe, &mut || Ok(()))
                .is_ok()
        );
        std::fs::create_dir(temp.path().join("b")).unwrap();
        assert!(
            workspace
                .reaching_manifests(Path::new("a"), &config, &mut probe, &mut || Ok(()))
                .is_err()
        );
        let b = RustSelectedManifestMount::from_source(
            "b/Cargo.toml",
            "[package]\nname='b'\nversion='0.1.0'\n",
        )
        .unwrap();
        workspace = RustTargetConfigurationWorkspace::new(vec![manifest, b]);
        assert!(
            workspace
                .reaching_manifests(Path::new("a"), &config, &mut probe, &mut || Ok(()))
                .unwrap()
                .contains(Path::new("b/Cargo.toml"))
        );
        std::os::unix::fs::symlink(external.path(), temp.path().join("link")).unwrap();
        assert_eq!(
            project.probe_exact_path_absence(Path::new("link/missing")),
            ProjectPathAbsence::PresentOrUnproven
        );
        let symlink = RustSelectedManifestMount::from_source(
            "a/Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='../link/missing'}\n",
        )
        .unwrap();
        let workspace = RustTargetConfigurationWorkspace::new(vec![symlink]);
        assert!(
            workspace
                .reaching_manifests(Path::new("a"), &config, &mut probe, &mut || Ok(()))
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: roots reaching a unit must use their own patch configuration"
    )]
    fn build_root_overrides_apply_to_the_reached_unit() {
        use super::*;
        let make = |path, source| RustSelectedManifestMount::from_source(path, source).unwrap();
        let manifests = vec![
            make(
                "a/Cargo.toml",
                "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='../b'}\n[patch.crates-io]\nwidget={path='../x'}\n",
            ),
            make(
                "b/Cargo.toml",
                "[package]\nname='b'\nversion='0.1.0'\n[dependencies]\nwidget='1'\n[patch.crates-io]\nwidget={path='../y'}\n",
            ),
            make("c/Cargo.toml", "[package]\nname='c'\nversion='0.1.0'\n"),
            make(
                "x/Cargo.toml",
                "[package]\nname='widget'\nversion='1.0.0'\n[lib]\nname='x_lib'\n",
            ),
            make(
                "y/Cargo.toml",
                "[package]\nname='widget'\nversion='1.0.0'\n[lib]\nname='y_lib'\n",
            ),
        ];
        let mut workspace = RustTargetConfigurationWorkspace::new(manifests);
        let config = RustCargoConfiguration::default();
        let closure = |root: &str| {
            workspace
                .reaching_manifests(Path::new(root), &config, &mut |_| false, &mut || Ok(()))
                .unwrap()
        };
        assert!(closure("a").contains(Path::new("b/Cargo.toml")));
        assert!(closure("a").contains(Path::new("x/Cargo.toml")));
        assert!(!closure("a").contains(Path::new("y/Cargo.toml")));
        assert!(!closure("c").contains(Path::new("b/Cargo.toml")));
        let a = workspace
            .configuration_for_build_root(
                Path::new("b/Cargo.toml"),
                RustCallerTargetKind::Library,
                Path::new("a"),
                &config,
                None,
                None,
                &mut || Ok(()),
            )
            .unwrap();
        let b = workspace
            .configuration_for_build_root(
                Path::new("b/Cargo.toml"),
                RustCallerTargetKind::Library,
                Path::new("b"),
                &config,
                None,
                None,
                &mut || Ok(()),
            )
            .unwrap();
        assert!(a.extern_names.contains("x_lib"), "{:?}", a.extern_names);
        assert!(b.extern_names.contains("y_lib"), "{:?}", b.extern_names);
        // A local patch candidate without the matching lock proof cannot certify either name.
        assert!(!a.extern_names_complete && !b.extern_names_complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: unproved local dependency absence cannot remove a reaching edge"
    )]
    fn reaching_closure_needs_recorded_in_tree_absence() {
        use super::*;
        let manifest = RustSelectedManifestMount::from_source("a/Cargo.toml", "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\ndep={path='../absent',optional=true}\n").unwrap();
        let workspace = RustTargetConfigurationWorkspace::new(vec![manifest]);
        let config = RustCargoConfiguration::default();
        assert!(
            workspace
                .reaching_manifests(Path::new("a"), &config, &mut |_| false, &mut || Ok(()))
                .is_err()
        );
        let mut checked = Vec::new();
        let reached = workspace
            .reaching_manifests(
                Path::new("a"),
                &config,
                &mut |path| {
                    checked.push(path.to_path_buf());
                    true
                },
                &mut || Ok(()),
            )
            .unwrap();
        assert_eq!(checked, vec![PathBuf::from("absent")]);
        assert_eq!(reached, BTreeSet::from([PathBuf::from("a/Cargo.toml")]));
        let escaping = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\ndep={path='../outside'}\n",
        )
        .unwrap();
        let workspace = RustTargetConfigurationWorkspace::new(vec![escaping]);
        assert!(
            workspace
                .reaching_manifests(Path::new(""), &config, &mut |_| true, &mut || Ok(()))
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: a --cfg rustflag may enable a target-specific local dependency"
    )]
    fn reaching_closure_includes_every_target_and_rejects_unknown_path_bases() {
        use super::*;
        let make = |path, source| RustSelectedManifestMount::from_source(path, source).unwrap();
        let root = "[package]\nname='a'\nversion='0.1.0'\n[target.'cfg(that)'.dependencies]\nb={path='../b',optional=true}\n";
        let dep = "[package]\nname='b'\nversion='0.1.0'\n";
        let workspace = RustTargetConfigurationWorkspace::new(vec![
            make("a/Cargo.toml", root),
            make("b/Cargo.toml", dep),
        ]);
        let config = RustCargoConfiguration::from_files([(
            PathBuf::from("a/.cargo/config.toml"),
            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                b"[build]\nrustflags=['--cfg','that']\n",
            )
            .unwrap(),
        )]);
        assert!(
            workspace
                .reaching_manifests(Path::new("a"), &config, &mut |_| false, &mut || Ok(()))
                .unwrap()
                .contains(Path::new("b/Cargo.toml"))
        );
        let unknown =
            "[package]\nname='a'\nversion='0.1.0'\n[dependencies]\nb={path='b',base='somewhere'}\n";
        let workspace = RustTargetConfigurationWorkspace::new(vec![make("Cargo.toml", unknown)]);
        assert!(
            workspace
                .reaching_manifests(Path::new(""), &config, &mut |_| true, &mut || Ok(()))
                .is_err()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17094: unresolved Cargo path bases cannot reject a speculative package"
    )]
    fn unresolved_path_bases_do_not_prove_invalid_invocation() {
        use super::*;
        for case in [
            "direct",
            "inherited",
            "manifest_patch",
            "config_patch",
            "extra_key",
        ] {
            let workspace_deps = if case == "inherited" {
                "[workspace.dependencies]\nfoo={path='app/foo',base='workspace'}\n"
            } else {
                ""
            };
            let patch = if case == "manifest_patch" {
                "[patch.crates-io]\nfoo={path='app/foo',base='workspace'}\n"
            } else {
                ""
            };
            let dep = match case {
                "direct" => "foo={path='foo',base='workspace'}",
                "inherited" => "foo.workspace=true",
                "extra_key" => "foo={path='foo',extra_unknown='ignored'}",
                _ => "foo='1'",
            };
            let root = format!("[workspace]\nmembers=['app']\n{workspace_deps}{patch}");
            let app = format!("[package]\nname='app'\nversion='0.1.0'\n[dependencies]\n{dep}\n");
            let make =
                |path, source: &str| RustSelectedManifestMount::from_source(path, source).unwrap();
            let workspace = RustTargetConfigurationWorkspace::new(vec![
                make("w/Cargo.toml", &root),
                make("w/app/Cargo.toml", &app),
                make(
                    "w/app/foo/Cargo.toml",
                    "[package]\nname='foo'\nversion='1.0.0'\n[dependencies]\nbroken.workspace=true\n",
                ),
                make(
                    "w/foo/Cargo.toml",
                    "[workspace]\n[package]\nname='foo'\nversion='1.0.0'\n",
                ),
            ]);
            let config = if case == "config_patch" {
                RustCargoConfiguration::from_files([(
                    PathBuf::from("w/.cargo/config.toml"),
                    crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                        b"[patch.crates-io]\nfoo={path='app/foo',base='workspace'}\n",
                    )
                    .unwrap(),
                )])
                .with_acquisition_complete(true)
            } else {
                RustCargoConfiguration::default().with_acquisition_complete(true)
            };
            let mut failures = workspace
                .workspace_failures(&config, &BTreeSet::new(), &mut || Ok(()))
                .unwrap();
            if case != "extra_key" {
                assert!(
                    !failures.failed_roots().contains_key(Path::new("w")),
                    "{case}: a speculative path must not reject the workspace"
                );
            }
            failures.intrinsic.insert(
                PathBuf::from("w/app/foo/Cargo.toml"),
                "bad candidate".into(),
            );
            let members = workspace
                .invocation_members(Path::new("w"), &config, &mut || Ok(()))
                .unwrap();
            if case == "direct" || case == "inherited" {
                assert!(
                    !members.contains(Path::new("w/app/foo/Cargo.toml")),
                    "unresolved base must not create an automatic member"
                );
            }
            let status = workspace.validate_invocation_with_members(
                Path::new("w"),
                &members,
                &config,
                false,
                &failures,
                &mut |_| false,
                &mut || Ok(()),
            );
            if case == "extra_key" {
                assert!(
                    matches!(status, Err(ReachingClosureFailure::InvalidWorkspace(_))),
                    "{case}: {status:?}"
                );
            } else {
                assert!(
                    matches!(status, Err(ReachingClosureFailure::WorkspaceUncertain(_))),
                    "{case}: {status:?}"
                );
            }
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: cancelled configuration preparation retained partial features"
    )]
    fn cancelled_workspace_configuration_preparation_is_not_cached() {
        use super::*;
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[features]\ndefault=['a']\na=[]\n",
        )
        .unwrap();
        let mut workspace = RustTargetConfigurationWorkspace::new(vec![manifest.clone()]);
        let config = RustCargoConfiguration::default();
        assert!(
            workspace
                .configuration(
                    Path::new("Cargo.toml"),
                    RustCallerTargetKind::Library,
                    &config,
                    &mut || Err("cancelled".into())
                )
                .is_err()
        );
        assert!(workspace.features.is_empty());
        let actual = workspace
            .configuration(
                Path::new("Cargo.toml"),
                RustCallerTargetKind::Library,
                &config,
                &mut || Ok(()),
            )
            .unwrap();
        let expected = rust_target_configuration_before_preparation(
            Path::new("Cargo.toml"),
            RustCallerTargetKind::Library,
            vec![manifest],
            &config,
        )
        .unwrap();
        assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11825: scoped operations refused configuration-only derivations as UnprovedStage"
    )]
    fn configuration_bin_includes_same_package_library_extern() {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname = \"library-name\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let configuration = RustCargoConfiguration::default();
        let targets = rust_crate_targets(
            [
                (PathBuf::from("src/lib.rs"), Oid::zero()),
                (PathBuf::from("src/main.rs"), Oid::zero()),
            ],
            vec![manifest.clone()],
            &configuration,
        )
        .unwrap();
        let binary = targets
            .iter()
            .find(|target| target.kind == RustCallerTargetKind::Binary)
            .unwrap();
        let facts = rust_target_configuration(
            &binary.manifest_path,
            binary.kind,
            vec![manifest],
            &configuration,
        )
        .unwrap();
        assert!(facts.extern_names.contains("library_name"));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#14438: a binary's same-package library can shadow core")]
    fn binary_keeps_same_package_core_library_in_extern_names() {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[lib]\nname='core'\n",
        )
        .unwrap();
        let config = rust_target_configuration(
            Path::new("Cargo.toml"),
            RustCallerTargetKind::Binary,
            vec![manifest],
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        assert!(config.extern_names.contains("core"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15085: string requirements lost their selected Cargo patch route"
    )]
    fn string_requirement_uses_selected_patch_manifest() {
        let root = |patch: &str| {
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                &format!(
                    "[package]\nname='root'\nversion='0.1.0'\n[dependencies]\nfoo='1'\n{patch}"
                ),
            )
            .unwrap()
        };
        let foo = RustSelectedManifestMount::from_source(
            "foo/Cargo.toml",
            "[package]\nname='foo'\nversion='1.0.0'\n",
        )
        .unwrap();
        let config = |root| {
            rust_target_configuration(
                Path::new("Cargo.toml"),
                RustCallerTargetKind::Library,
                vec![root, foo.clone()],
                &RustCargoConfiguration::default(),
            )
            .unwrap()
        };
        let absent = config(root(""));
        assert!(!absent.extern_names_complete);
        assert_eq!(
            absent.extern_name_gaps[0].reason,
            RustExternNameGapReason::UnrenamedManifestNotSelected
        );
        let patched = config(root("[patch.crates-io]\nfoo={path='foo'}\n"));
        assert!(!patched.extern_names_complete);
        assert!(
            patched.extern_name_gaps.iter().any(
                |gap| gap.reason == RustExternNameGapReason::PatchedDependencySelectionUnproven
            )
        );
        assert!(patched.extern_names.contains("foo"));
        let root_mount = root("[patch.crates-io]\nfoo={path='foo'}\n");
        let targets = rust_crate_targets(
            [
                (PathBuf::from("src/lib.rs"), Oid::zero()),
                (PathBuf::from("foo/src/lib.rs"), Oid::zero()),
            ],
            vec![root_mount, foo.clone()],
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        assert!(
            targets
                .iter()
                .find(|target| target.manifest_path == Path::new("Cargo.toml"))
                .unwrap()
                .dependencies
                .iter()
                .any(|dependency| dependency.manifest_path.as_deref()
                    == Some(Path::new("foo/Cargo.toml")))
        );
        let renamed = config(root(
            "[patch.crates-io]\nfoo={package='other',git='https://example.com/other'}\nlocal={package='foo',path='foo'}\n",
        ));
        assert!(renamed.extern_names.contains("foo"));
        assert!(
            !renamed.extern_name_gaps.iter().any(|gap| {
                gap.reason == RustExternNameGapReason::EffectiveDependencyUnresolved
            })
        );
        let incompatible = config(root(
            "[patch.crates-io]\nfoo={path='foo', package='other'}\n",
        ));
        assert!(!incompatible.extern_names_complete);
        let uncertain = config(root(
            "[patch.crates-io]\nfoo={path='foo'}\nother={package='foo',path='missing'}\n",
        ));
        assert!(!uncertain.extern_names_complete);
        let malformed = config(root(
            "[patch.crates-io]\nfoo='invalid'\nother={package='foo',path='foo'}\n",
        ));
        assert!(!malformed.extern_names_complete);
        let mismatch = RustSelectedManifestMount::from_source("Cargo.toml", "[package]\nname='root'\nversion='0.1.0'\n[dependencies]\nfoo='2'\n[patch.crates-io]\nfoo={path='foo'}\n").unwrap();
        assert!(!config(mismatch).extern_names_complete);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: an unrenamed dependency needs its recorded library target to close extern names"
    )]
    fn unrenamed_dependency_requires_recorded_safe_library_name() {
        let root = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget={path='widget'}\n",
        )
        .unwrap();
        let dependency = RustSelectedManifestMount::from_source(
            "widget/Cargo.toml",
            "[package]\nname='widget'\nversion='1.0.0'\n[lib]\nname='safe_widget'\n",
        )
        .unwrap();
        let facts = |mounts| {
            rust_target_configuration(
                Path::new("Cargo.toml"),
                RustCallerTargetKind::Library,
                mounts,
                &RustCargoConfiguration::default(),
            )
            .unwrap()
        };
        let missing = facts(vec![root.clone()]);
        assert!(!missing.extern_names_complete);
        assert!(missing.extern_name_gaps.iter().any(|gap| {
            gap.dependency_key == "widget"
                && gap.reason == RustExternNameGapReason::UnrenamedManifestNotSelected
        }));
        let recorded = facts(vec![root, dependency]);
        assert!(recorded.extern_names_complete);
        assert!(recorded.extern_names.contains("safe_widget"));
        assert!(!recorded.extern_names.contains("std"));
        assert!(!recorded.extern_names.contains("core"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#14438: Cargo keys do not prove effective extern names")]
    fn configuration_names_require_a_rename_or_mounted_library() {
        let root = |dependencies: &str| {
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                &format!("[package]\nname='root'\nversion='0.1.0'\n[dependencies]\n{dependencies}"),
            )
            .unwrap()
        };
        let config = RustCargoConfiguration::default();
        let facts = |mounts| {
            rust_target_configuration(
                Path::new("Cargo.toml"),
                RustCallerTargetKind::Library,
                mounts,
                &config,
            )
            .unwrap()
        };
        assert!(facts(vec![root("")]).extern_names_complete);
        let missing = facts(vec![root("unknown='1'")]);
        assert!(!missing.extern_names_complete);
        assert_eq!(missing.extern_name_gaps[0].dependency_key, "unknown");
        assert!(facts(vec![root("alias={package='unknown',version='1'}")]).extern_names_complete);
        let explicit_same = facts(vec![root("unknown={package='unknown',version='1'}")]);
        assert!(explicit_same.extern_names_complete);
        assert!(explicit_same.extern_names.contains("unknown"));
        let fake_core = RustSelectedManifestMount::from_source(
            "fake-core/Cargo.toml",
            "[package]\nname='core'\nversion='1.0.0'\n[lib]\nname='fake_core'\n",
        )
        .unwrap();
        let explicit = facts(vec![
            root("core={package='core',path='fake-core'}"),
            fake_core.clone(),
        ]);
        assert!(explicit.extern_names_complete);
        assert!(explicit.extern_names.contains("core"));
        assert!(!explicit.extern_names.contains("fake_core"));
        let implicit = facts(vec![root("core={path='fake-core'}"), fake_core]);
        assert!(implicit.extern_names.contains("fake_core"));
        let dependency = RustSelectedManifestMount::from_source(
            "dep/Cargo.toml",
            "[package]\nname='dependency'\nversion='1.0.0'\n[lib]\nname='core'\n",
        )
        .unwrap();
        let mounted = facts(vec![root("dependency={path='dep'}"), dependency.clone()]);
        assert!(mounted.extern_names_complete);
        assert!(mounted.extern_names.contains("core"));
        let patched = facts(vec![
            root("dependency='1'\n[patch.crates-io]\ndependency={path='dep'}"),
            dependency,
        ]);
        assert!(!patched.extern_names_complete);
        assert!(
            patched.extern_name_gaps.iter().any(
                |gap| gap.reason == RustExternNameGapReason::PatchedDependencySelectionUnproven
            )
        );
        assert!(patched.extern_names.contains("core"));
    }

    #[test]
    #[hardwon(
        "#17001: an explicit package equal to the dependency key binds the key, not the lib name"
    )]
    fn explicit_package_equal_to_the_key_binds_the_key() {
        let root = |dependency: &str| {
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                &format!("[package]\nname='app'\nversion='0.1.0'\n[dependencies]\n{dependency}"),
            )
            .unwrap()
        };
        let widget = || {
            RustSelectedManifestMount::from_source(
                "widget/Cargo.toml",
                "[package]\nname='widget'\nversion='1.0.0'\n[lib]\nname='widget_impl'\n",
            )
            .unwrap()
        };
        let configuration = RustCargoConfiguration::default();
        let facts = |mounts| {
            rust_target_configuration(
                Path::new("Cargo.toml"),
                RustCallerTargetKind::Library,
                mounts,
                &configuration,
            )
            .unwrap()
        };
        let explicit = facts(vec![
            root("widget={package='widget',path='widget'}"),
            widget(),
        ]);
        assert!(explicit.extern_names_complete, "{explicit:?}");
        assert!(explicit.extern_names.contains("widget"));
        assert!(!explicit.extern_names.contains("widget_impl"));
        let implicit = facts(vec![root("widget={path='widget'}"), widget()]);
        assert!(implicit.extern_names_complete, "{implicit:?}");
        assert!(implicit.extern_names.contains("widget_impl"));
        assert!(!implicit.extern_names.contains("widget"));
        // An explicit package equal to the key needs no lock proof of the
        // patch selection: the binding is the key regardless of the selected
        // candidate.
        let patched = facts(vec![
            root(
                "widget={package='widget',version='1'}\n[patch.crates-io]\nwidget={path='widget'}",
            ),
            widget(),
        ]);
        assert!(patched.extern_names_complete, "{patched:?}");
        assert!(patched.extern_names.contains("widget"));
        assert!(!patched.extern_names.contains("widget_impl"));
        // An inherited dependency reaches patch selection through the workspace
        // declaration. A non-string package name cannot establish its binding.
        assert!(RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget={workspace=true}\n[workspace]\n[workspace.dependencies]\nwidget={package=true,version='1'}\n[patch.crates-io]\nwidget={path='widget'}",
        ).is_err());
        // The same rule names the resolved crate-target edge.
        for (dependency, expected) in [
            ("widget={package='widget',path='widget'}", "widget"),
            ("widget={path='widget'}", "widget_impl"),
        ] {
            let targets = rust_crate_targets(
                [
                    (PathBuf::from("src/lib.rs"), Oid::zero()),
                    (PathBuf::from("widget/src/lib.rs"), Oid::zero()),
                ],
                vec![root(dependency), widget()],
                &configuration,
            )
            .unwrap();
            let app = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("Cargo.toml"))
                .expect("app has a library target");
            assert_eq!(
                app.dependencies
                    .iter()
                    .map(|dependency| dependency.extern_name.as_str())
                    .collect::<Vec<_>>(),
                vec![expected],
                "{dependency}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#17001: workspace inheritance of an explicit package equal to the key binds the key"
    )]
    fn workspace_inherited_explicit_package_equal_to_the_key_binds_the_key() {
        let workspace = |dependency: &str| {
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                &format!("[workspace]\nmembers=['app']\n[workspace.dependencies]\n{dependency}"),
            )
            .unwrap()
        };
        let app = || {
            RustSelectedManifestMount::from_source(
                "app/Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget={workspace=true}\n",
            )
            .unwrap()
        };
        let widget = || {
            RustSelectedManifestMount::from_source(
                "widget/Cargo.toml",
                "[package]\nname='widget'\nversion='1.0.0'\n[lib]\nname='widget_impl'\n",
            )
            .unwrap()
        };
        let configuration = RustCargoConfiguration::default();
        let facts = |mounts| {
            rust_target_configuration(
                Path::new("app/Cargo.toml"),
                RustCallerTargetKind::Library,
                mounts,
                &configuration,
            )
            .unwrap()
        };
        let explicit = facts(vec![
            workspace("widget={package='widget',path='widget'}"),
            app(),
            widget(),
        ]);
        assert!(explicit.extern_names_complete, "{explicit:?}");
        assert!(explicit.extern_names.contains("widget"));
        assert!(!explicit.extern_names.contains("widget_impl"));
        let implicit = facts(vec![workspace("widget={path='widget'}"), app(), widget()]);
        assert!(implicit.extern_names_complete, "{implicit:?}");
        assert!(implicit.extern_names.contains("widget_impl"));
        assert!(!implicit.extern_names.contains("widget"));
    }
    use super::*;
    use brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction;
    use brokk_bifrost_test_macros::hardwon;

    fn missing_feature_inventory(dependency: &str, patch: &str, config: &str) -> Vec<bool> {
        missing_feature_inventory_with_declaration(dependency, patch, config, false)
    }

    fn missing_feature_inventory_with_declaration(
        dependency: &str,
        patch: &str,
        config: &str,
        direct: bool,
    ) -> Vec<bool> {
        missing_feature_inventory_for_table(dependency, patch, config, direct, "dependencies")
    }

    fn missing_feature_inventory_for_table(
        dependency: &str,
        patch: &str,
        config: &str,
        direct: bool,
        table: &str,
    ) -> Vec<bool> {
        let sources = [
            (
                "Cargo.toml",
                format!(
                    "[workspace]\nresolver='2'\nmembers=['a','b']\n[workspace.dependencies]\nmissing={}\n{patch}",
                    if direct { "'1'" } else { dependency }
                ),
            ),
            (
                "a/Cargo.toml",
                format!(
                    "[package]\nname='a'\nedition='2021'\n[{table}]\nmissing={}\n",
                    if direct {
                        dependency
                    } else {
                        "{workspace=true}"
                    }
                ),
            ),
            (
                "b/Cargo.toml",
                "[package]\nname='b'\nversion='1.0.0'\nedition='2021'\n".to_owned(),
            ),
        ];
        let manifests: BTreeMap<_, _> = sources
            .into_iter()
            .map(|(path, source)| {
                (
                    PathBuf::from(path),
                    RustSelectedManifestMount::from_source(path, &source).unwrap(),
                )
            })
            .collect();
        let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
        let configuration = RustCargoConfiguration::from_files([(
            PathBuf::from(".cargo/config.toml"),
            crate::cargo_config::RustCargoConfigDocument::from_source_bytes(config.as_bytes())
                .unwrap(),
        )])
        .with_acquisition_complete(true);
        let features = fixed_build_features(&manifests, &documents, &configuration).unwrap();
        ["a/Cargo.toml", "b/Cargo.toml"]
            .into_iter()
            .map(|path| features[Path::new(path)].inventory_complete)
            .collect()
    }

    #[test]
    #[hardwon(
        "#17935: missing external manifests made unrelated workspace feature inventories incomplete"
    )]
    fn missing_registry_feature_manifests_do_not_poison_workspace() {
        for dep in ["'1'", "{version='1',registry='private'}"] {
            assert_eq!(missing_feature_inventory(dep, "", ""), [true, true]);
        }
    }

    #[test]
    #[hardwon("#17955: missing registry manifests cannot certify resolver v1 feature inventory")]
    fn missing_registry_keeps_resolver_v1_inventory_incomplete() {
        for (resolver, expected) in [("1", false), ("2", true)] {
            let sources = [
                (
                    "Cargo.toml",
                    format!("[workspace]\nresolver='{resolver}'\nmembers=['a']\n"),
                ),
                (
                    "a/Cargo.toml",
                    "[package]\nname='a'\nedition='2021'\n[dependencies]\nmissing='1'\n".to_owned(),
                ),
            ];
            let manifests: BTreeMap<_, _> = sources
                .into_iter()
                .map(|(path, source)| {
                    (
                        PathBuf::from(path),
                        RustSelectedManifestMount::from_source(path, &source).unwrap(),
                    )
                })
                .collect();
            let documents = super::super::target_discovery::cargo_manifest_documents(&manifests);
            let config = RustCargoConfiguration::default().with_acquisition_complete(true);
            let features = fixed_build_features(&manifests, &documents, &config).unwrap();
            let member = features
                .get(Path::new("a/Cargo.toml"))
                .expect("member inventory produced");
            assert_eq!(
                member.inventory_complete, expected,
                "{resolver}: {member:?}"
            );
            assert!(
                member.complete,
                "member's own all-features selection remains known"
            );
        }
    }

    #[test]
    #[hardwon("#17935: missing git manifests can request features from absolute workspace paths")]
    fn missing_git_feature_manifest_keeps_workspace_incomplete() {
        for dep in [
            "{git='https://example.com/dep.git'}",
            "{git='https://example.com/dep.git',version='1'}",
        ] {
            assert_eq!(missing_feature_inventory(dep, "", ""), [false, false]);
        }
    }

    #[test]
    #[hardwon(
        "#17935: malformed direct dependency feature requests cannot certify inventory completeness"
    )]
    fn invalid_direct_dependency_feature_keeps_workspace_incomplete() {
        assert_eq!(
            missing_feature_inventory_with_declaration(
                "{version='1',features=['dep:bar']}",
                "",
                "",
                true
            ),
            [false, false]
        );
        assert_eq!(
            missing_feature_inventory_with_declaration(
                "{version='1',features=['normal']}",
                "",
                "",
                true
            ),
            [true, true]
        );
    }

    #[test]
    #[hardwon("#17935: an invalid direct package rename cannot certify feature inventory")]
    fn invalid_direct_dependency_package_keeps_workspace_incomplete() {
        assert_eq!(
            missing_feature_inventory_with_declaration("{version='1',package=''}", "", "", true),
            [false, false]
        );
        assert_eq!(
            missing_feature_inventory_with_declaration(
                "{version='1',package='valid_package'}",
                "",
                "",
                true
            ),
            [true, true]
        );
    }

    #[test]
    #[hardwon("#17935: malformed dependency kinds and declarations cannot certify completeness")]
    fn malformed_dependency_declarations_are_incomplete() {
        for table in ["dev-dependencies", "target.'cfg(unix)'.dev-dependencies"] {
            assert_eq!(
                missing_feature_inventory_for_table(
                    "{version='1',optional=true}",
                    "",
                    "",
                    true,
                    table
                ),
                [false, false]
            );
        }
        for dep in [
            "{version='1',workspace=false}",
            "{version='1',default-features=true,default_features=true}",
            "{version='1',surprise=true}",
            "{version='1',features=['-invalid']}",
            "{workspace=true,version='1'}",
        ] {
            assert_eq!(
                missing_feature_inventory_with_declaration(dep, "", "", true),
                [false, false],
                "{dep}"
            );
        }
        assert_eq!(
            missing_feature_inventory_for_table("'1'", "", "", true, "dev-dependencies"),
            [true, true]
        );
    }

    #[test]
    #[hardwon("#17935: overrides can redirect external feature requests into workspace packages")]
    fn overrides_keep_missing_external_inventory_incomplete() {
        for (patch, config) in [
            ("[patch.crates-io]\nb={path='b'}\n", ""),
            ("", "[patch.crates-io]\nb={path='b'}\n"),
            (
                "[patch.crates-io]\nb={git='https://example.com/b.git'}\n",
                "",
            ),
            (
                "",
                "[patch.crates-io]\nb={git='https://example.com/b.git'}\n",
            ),
            (
                "[patch.crates-io]\nb={version='1',registry='private'}\n",
                "",
            ),
            (
                "",
                "[patch.crates-io]\nb={version='1',registry='private'}\n",
            ),
            ("", "paths=['b']\n"),
        ] {
            assert_eq!(
                missing_feature_inventory("'1'", patch, config),
                [false, false]
            );
        }
    }

    #[test]
    #[hardwon("#17935: missing local path manifests can request features on retained packages")]
    fn missing_path_feature_manifest_keeps_workspace_incomplete() {
        assert_eq!(
            missing_feature_inventory("{path='missing'}", "", ""),
            [false, false]
        );
    }

    /// A registry dependency that the workspace manifest patches to a member
    /// with a matching version is that member, as Cargo builds it; a patch
    /// whose version does not satisfy the requirement leaves it external.
    #[test]
    #[hardwon(
        "5f781c22c33c: Version-compatible workspace patch facts link a registry requirement to a member while an incompatible version stays external."
    )]
    fn crate_inventory_follows_a_workspace_patch_to_a_member() {
        for (requirement, patched) in [("0.1.0", true), ("2", false)] {
            let manifests = vec![
                RustSelectedManifestMount::from_source(
                    "Cargo.toml",
                    "[workspace]\nmembers=[\"a\",\"b\"]\n[patch.crates-io]\nb={path=\"b\"}\n",
                )
                .unwrap(),
                RustSelectedManifestMount::from_source(
                    "a/Cargo.toml",
                    &format!(
                        "[package]\nname=\"a\"\nedition=\"2021\"\n[dependencies]\nb=\"{requirement}\"\n"
                    ),
                )
                .unwrap(),
                RustSelectedManifestMount::from_source(
                    "b/Cargo.toml",
                    "[package]\nname=\"b\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                )
                .unwrap(),
            ];
            let targets = rust_crate_targets(
                ["a/src/lib.rs", "b/src/lib.rs"]
                    .into_iter()
                    .map(|path| (PathBuf::from(path), Oid::zero())),
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let a = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("a/Cargo.toml"))
                .expect("a has a library target");
            let routes = a
                .dependencies
                .iter()
                .map(|dependency| {
                    (
                        dependency.extern_name.as_str(),
                        dependency.manifest_path.as_deref(),
                    )
                })
                .collect::<Vec<_>>();
            let expected = patched.then_some(Path::new("b/Cargo.toml"));
            assert_eq!(routes, vec![("b", expected)], "{requirement}: {a:?}");
        }
    }

    #[test]
    #[hardwon(
        "3dc93c95f31f: quicksilver round 3 on brokk-bifrost-rust: patched package version omitted from topology identity"
    )]
    fn patch_version_route_changes_require_a_new_topology_identity() {
        for inherited in [false, true] {
            let evaluate = |version: &str| {
                let workspace = format!(
                    "[workspace]\nmembers=[\"a\",\"b\"]\n[workspace.package]\nversion=\"{version}\"\n[patch.crates-io]\nb={{path=\"b\"}}\n"
                );
                let package_version = if inherited {
                    "version.workspace=true".to_string()
                } else {
                    format!("version=\"{version}\"")
                };
                let manifests = vec![
                    RustSelectedManifestMount::from_source("Cargo.toml", &workspace).unwrap(),
                    RustSelectedManifestMount::from_source(
                        "a/Cargo.toml",
                        "[package]\nname=\"a\"\nedition=\"2021\"\n[dependencies]\nb=\"0.1\"\n",
                    )
                    .unwrap(),
                    RustSelectedManifestMount::from_source(
                        "b/Cargo.toml",
                        &format!("[package]\nname=\"b\"\nedition=\"2021\"\n{package_version}\n"),
                    )
                    .unwrap(),
                ];
                let identity = manifests
                    .iter()
                    .map(|m| m.document.topology_digest())
                    .collect::<Vec<_>>();
                let targets = rust_crate_targets(
                    ["a/src/lib.rs", "b/src/lib.rs"]
                        .into_iter()
                        .map(|p| (PathBuf::from(p), Oid::zero())),
                    manifests,
                    &RustCargoConfiguration::default(),
                )
                .unwrap();
                let a = targets.iter().find(|t| t.name == "a").unwrap();
                (identity, a.dependencies[0].manifest_path.clone())
            };
            let (compatible_identity, compatible_route) = evaluate("0.1.0");
            let (incompatible_identity, incompatible_route) = evaluate("2.0.0");
            assert_eq!(compatible_route, Some(PathBuf::from("b/Cargo.toml")));
            assert_eq!(incompatible_route, None);
            assert_ne!(
                compatible_identity, incompatible_identity,
                "inherited={inherited}"
            );
        }
    }

    #[test]
    #[hardwon(
        "3dc93c95f31f: quicksilver round 3 on brokk-bifrost-rust: weak dependency feature propagated unconditionally"
    )]
    fn crate_inventory_weak_feature_requires_an_enabled_optional_dependency() {
        // Cargo's feature graph, including weak edges and dev unification.
        // The rows follow pinned Cargo 1.99.1 feature graphs.
        for (label, a_features, extra, expected_b) in [
            ("weak off", "default=[\"b?/on\"]", "", false),
            ("nonoptional edge", "default=[\"b?/on\"]", "", true),
            (
                "enabled by feature",
                "default=[\"enable\",\"b?/on\"]\nenable=[\"dep:b\"]",
                "",
                true,
            ),
            (
                "enabled by dev edge",
                "default=[\"b?/on\"]",
                "[dev-dependencies]\nb={path=\"../b\"}",
                true,
            ),
            ("non-default off", "extra=[\"b/on\"]", "", false),
            ("strong forwarding", "default=[\"b/on\"]", "", true),
            ("implicit activation", "default=[\"b\",\"b?/on\"]", "", true),
            (
                "normal edge",
                "default=[\"b?/on\"]",
                "[dev-dependencies]\nb={path=\"../b\",features=[\"other\"]}",
                true,
            ),
        ] {
            let optional = label != "nonoptional edge";
            // Dev requests belong to workspace members. Other cases exercise
            // request-driven dependency features rather than all-features roots.
            let workspace = if extra.is_empty() {
                "[workspace]\nresolver=\"2\"\nmembers=[\"driver\"]\nexclude=[\"a\",\"b\"]\n"
            } else {
                "[workspace]\nresolver=\"2\"\nmembers=[\"a\"]\nexclude=[\"driver\",\"b\"]\n"
            };
            let manifests = vec![
                RustSelectedManifestMount::from_source("Cargo.toml", workspace).unwrap(),
                RustSelectedManifestMount::from_source("driver/Cargo.toml", "[package]\nname=\"driver\"\nedition=\"2021\"\n[dependencies]\na={path=\"../a\"}\n").unwrap(),
                RustSelectedManifestMount::from_source("a/Cargo.toml", &format!("[package]\nname=\"a\"\nedition=\"2021\"\n[dependencies]\nb={{path=\"../b\",optional={optional}}}\n[features]\n{a_features}\n{extra}\n")).unwrap(),
                RustSelectedManifestMount::from_source("b/Cargo.toml", "[package]\nname=\"b\"\nedition=\"2021\"\n[features]\non=[]\nother=[]\n").unwrap(),
            ];
            let targets = rust_crate_targets(
                ["driver/src/lib.rs", "a/src/lib.rs", "b/src/lib.rs"]
                    .into_iter()
                    .map(|p| (PathBuf::from(p), Oid::zero())),
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let b = targets.iter().find(|t| t.name == "b").unwrap();
            assert_eq!(
                b.features.contains("on"),
                expected_b,
                "{label}: {targets:?}"
            );
            assert_eq!(b.inventory_complete, expected_b, "{label}: {targets:?}");
            if label == "normal edge" {
                assert!(b.features.contains("other"), "{targets:?}");
            }
            let a = targets.iter().find(|t| t.name == "a").unwrap();
            if label == "strong forwarding" || label == "implicit activation" {
                assert!(a.features.contains("b"), "{label}: {targets:?}");
            } else if label == "enabled by feature" {
                assert!(
                    !a.features.contains("b"),
                    "dep:b suppresses the implicit feature: {targets:?}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14438: Cargo underscore default_features falsely disabled a cfg-not binder"
    )]
    fn underscore_default_features_keeps_conditional_standard_binder_active() {
        use super::*;
        let manifests = vec![
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nresolver='2'\nmembers=['a']\nexclude=['b']\n").unwrap(),
            RustSelectedManifestMount::from_source("a/Cargo.toml", "[package]\nname='a'\nedition='2021'\n[dependencies]\nb={path='../b',default_features=false}\n").unwrap(),
            RustSelectedManifestMount::from_source("b/Cargo.toml", "[package]\nname='b'\nedition='2021'\n[features]\ndefault=['std']\nstd=[]\n").unwrap(),
        ];
        let targets = rust_crate_targets(
            ["a/src/lib.rs", "b/src/lib.rs"]
                .into_iter()
                .map(|p| (PathBuf::from(p), Oid::zero())),
            manifests,
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        let b = targets.iter().find(|target| target.name == "b").unwrap();
        assert!(!b.features.contains("std"));
        let source = "#[cfg(not(feature=\"std\"))] extern crate self as core;";
        let tree = crate::test_helpers::parse_rust(source);
        let root = tree.root_node();
        let binder = root
            .named_children(&mut root.walk())
            .find(|node| {
                crate::syntax::unwrap_attributes(*node).kind() == "extern_crate_declaration"
            })
            .unwrap();
        let condition = crate::lexical_scope::rust_cfg_condition(binder, source);
        let atoms = merge_rust_configuration_atoms(&b.cfg_atoms, &b.features);
        assert_eq!(
            crate::cfg::crate_activation(&atoms, &condition),
            RustSelectedActivation::Active
        );
    }

    #[test]
    #[hardwon("#6846: defaults and host-only requests leaked into fixed-build placement")]
    fn crate_inventory_fixed_build_activation_boundaries() {
        for (label, dependency, b_features, b_library, expected, complete) in [
            (
                "optional activated by all features",
                "[dependencies]\nb={path=\"../b\",optional=true}",
                "default=[\"on\"]\non=[]",
                "",
                true,
                true,
            ),
            (
                "excluded enabled without defaults",
                "[dependencies]\nb={path=\"../b\",default-features=false}",
                "default=[\"on\"]\non=[]",
                "",
                false,
                true,
            ),
            (
                "underscore default false",
                "[dependencies]\nb={path=\"../b\",default_features=false}",
                "default=[\"on\"]\non=[]",
                "",
                false,
                true,
            ),
            (
                "hyphenated default wins",
                "[dependencies]\nb={path=\"../b\",default_features=true,default-features=false}",
                "default=[\"on\"]\non=[]",
                "",
                false,
                true,
            ),
            (
                "excluded enabled defaults",
                "[dependencies]\nb={path=\"../b\"}",
                "default=[\"on\"]\non=[]",
                "",
                true,
                true,
            ),
            (
                "build-only feature",
                "[dependencies]\nb={path=\"../b\",default-features=false}\n[build-dependencies]\nb={path=\"../b\",features=[\"on\"]}",
                "on=[]",
                "",
                false,
                false,
            ),
            (
                "proc macro",
                "[dependencies]\nb={path=\"../b\",features=[\"on\"]}",
                "on=[]",
                "[lib]\nproc-macro=true",
                true,
                true,
            ),
            (
                "missing external graph",
                "[dependencies]\nb={path=\"../b\"}\nexternal={path=\"../external\"}",
                "on=[]",
                "",
                false,
                false,
            ),
        ] {
            let manifests = vec![
                RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nresolver=\"2\"\nmembers=[\"a\"]\nexclude=[\"b\"]\n").unwrap(),
                RustSelectedManifestMount::from_source("a/Cargo.toml", &format!("[package]\nname=\"a\"\nedition=\"2021\"\n{dependency}\n")).unwrap(),
                RustSelectedManifestMount::from_source("b/Cargo.toml", &format!("[package]\nname=\"b\"\nedition=\"2021\"\n{b_library}\n[features]\n{b_features}\n")).unwrap(),
            ];
            let targets = rust_crate_targets(
                ["a/src/lib.rs", "a/build.rs", "b/src/lib.rs"]
                    .into_iter()
                    .map(|p| (PathBuf::from(p), Oid::zero())),
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let b = targets.iter().find(|t| t.name == "b").unwrap();
            assert_eq!(b.features.contains("on"), expected, "{label}: {targets:?}");
            assert_eq!(b.inventory_complete, complete, "{label}: {targets:?}");
            let condition = RustCfgCondition::Expression(
                vec![
                    brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction::KeyValue {
                        key: "feature".into(),
                        value: "on".into(),
                    },
                ]
                .into_boxed_slice(),
            );
            let mut atoms = b.cfg_atoms.clone();
            atoms.extend(
                b.features
                    .iter()
                    .map(|feature| format!("feature = {feature:?}")),
            );
            let activation = crate::cfg::crate_activation(&atoms, &condition);
            assert_eq!(
                crate::cfg::crate_activation(
                    &atoms,
                    &RustCfgCondition::Atom("feature = \"on\"".into())
                ),
                activation,
                "{label}: compact atom activation"
            );
            let (site_activation, assumed, assignment) =
                crate::cfg::crate_site_cfg_activation(&atoms, &condition);
            let unknown = activation == RustSelectedActivation::Unknown;
            assert_eq!(
                site_activation,
                if unknown {
                    RustSelectedActivation::Active
                } else {
                    activation
                },
                "{label}: site activation chooses a satisfying assignment"
            );
            assert_eq!(assumed, unknown, "{label}: site assumption");
            assert_eq!(assignment.is_some(), unknown, "{label}: site assignment");
            assert_eq!(
                crate::cfg::crate_activation_under_site_cfg(
                    &atoms,
                    &condition,
                    assignment.as_ref()
                ),
                site_activation,
                "{label}: candidate under the site's assignment"
            );
            assert_eq!(
                crate::cfg::crate_activation_under_site_cfg(&atoms, &condition, None),
                activation,
                "{label}: candidate activation"
            );
            assert_eq!(
                activation,
                if expected {
                    RustSelectedActivation::Active
                } else if complete {
                    RustSelectedActivation::Inactive
                } else {
                    RustSelectedActivation::Unknown
                },
                "{label}"
            );
        }
    }

    #[test]
    #[hardwon("#17955: resolver v1 can enable features through inactive target edges")]
    fn resolver_v1_feature_absence_is_unknown() {
        for (root, expected_complete) in [
            (
                "[workspace]\nresolver='1'\nmembers=['a']\nexclude=['b']\n",
                false,
            ),
            (
                "[workspace]\nresolver='2'\nmembers=['a']\nexclude=['b']\n",
                true,
            ),
            (
                "[workspace]\nresolver='3'\nmembers=['a']\nexclude=['b']\n",
                true,
            ),
            ("[workspace]\nmembers=['a']\nexclude=['b']\n", false),
            (
                "[workspace]\nresolver='future'\nmembers=['a']\nexclude=['b']\n",
                false,
            ),
        ] {
            let manifests = vec![
                RustSelectedManifestMount::from_source("Cargo.toml", root).unwrap(),
                RustSelectedManifestMount::from_source("a/Cargo.toml", "[package]\nname='a'\nedition='2021'\n[dependencies]\nb={path='../b',features=['on']}\n[target.'cfg(any())'.dependencies]\nb={path='../b',features=['hidden']}\n").unwrap(),
                RustSelectedManifestMount::from_source("b/Cargo.toml", "[package]\nname='b'\nedition='2021'\n[features]\non=[]\nhidden=[]\n").unwrap(),
            ];
            let targets = rust_crate_targets(
                ["a/src/lib.rs", "b/src/lib.rs"]
                    .into_iter()
                    .map(|p| (PathBuf::from(p), Oid::zero())),
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let b = targets
                .iter()
                .find(|target| target.name == "b")
                .expect("dependency target discovered");
            assert_eq!(
                b.features.contains("on"),
                !root.contains("future"),
                "{root}: {b:?}"
            );
            assert!(!b.features.contains("hidden"), "{root}: {b:?}");
            assert_eq!(b.inventory_complete, expected_complete, "{root}: {b:?}");
            assert_eq!(
                b.cfg_atoms.contains(crate::cfg::INCOMPLETE_FEATURES_ATOM),
                !expected_complete,
                "{root}: {b:?}"
            );
            let atoms = merge_rust_configuration_atoms(&b.cfg_atoms, &b.features);
            for (feature, expected) in [
                (
                    "on",
                    if root.contains("future") {
                        RustSelectedActivation::Unknown
                    } else {
                        RustSelectedActivation::Active
                    },
                ),
                (
                    "hidden",
                    if expected_complete {
                        RustSelectedActivation::Inactive
                    } else {
                        RustSelectedActivation::Unknown
                    },
                ),
            ] {
                let condition = RustCfgCondition::Atom(format!("feature = {feature:?}"));
                assert_eq!(
                    crate::cfg::crate_activation(&atoms, &condition),
                    expected,
                    "{root}: {feature}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#17955: resolver v1 unifies host and target dependency features")]
    fn resolver_v1_host_transition_remains_incomplete() {
        let manifests = vec![
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nresolver='1'\nmembers=['a']\nexclude=['b']\n").unwrap(),
            RustSelectedManifestMount::from_source("a/Cargo.toml", "[package]\nname='a'\nedition='2021'\n[dependencies]\nb={path='../b',features=['on']}\n[build-dependencies]\nb={path='../b',features=['hidden']}\n").unwrap(),
            RustSelectedManifestMount::from_source("b/Cargo.toml", "[package]\nname='b'\nedition='2021'\n[features]\non=[]\nhidden=[]\n").unwrap(),
        ];
        let targets = rust_crate_targets(
            ["a/src/lib.rs", "a/build.rs", "b/src/lib.rs"]
                .into_iter()
                .map(|p| (PathBuf::from(p), Oid::zero())),
            manifests,
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        let b = targets
            .iter()
            .find(|target| target.name == "b")
            .expect("dependency discovered");
        assert!(!b.inventory_complete, "{b:?}");
        let atoms = merge_rust_configuration_atoms(&b.cfg_atoms, &b.features);
        assert_eq!(
            crate::cfg::crate_activation(
                &atoms,
                &RustCfgCondition::Atom("feature = \"hidden\"".into())
            ),
            RustSelectedActivation::Unknown
        );
    }

    #[test]
    #[hardwon("#17955: resolver defaults follow the root package edition")]
    fn resolver_defaults_follow_root_edition() {
        for (extra, complete) in [
            ("", true),
            ("edition='2018'\n", true),
            ("edition='2021'\n", true),
            ("edition='2024'\n", true),
            (
                "edition.workspace=true\n[workspace]\n[workspace.package]\nedition='2024'\n",
                true,
            ),
            ("edition='2024'\nresolver='1'\n", true),
            (
                "edition='2021'\nresolver='2'\n[workspace]\nresolver='2'\n",
                false,
            ),
        ] {
            let manifest = format!("[package]\nname='root'\n{extra}");
            if extra.is_empty() || extra == "edition='2018'\n" {
                let mount =
                    RustSelectedManifestMount::from_source("Cargo.toml", &manifest).unwrap();
                let manifests = BTreeMap::from([(PathBuf::from("Cargo.toml"), mount)]);
                let documents =
                    super::super::target_discovery::cargo_manifest_documents(&manifests);
                assert_eq!(
                    has_separated_feature_resolver(Path::new(""), &manifests, &documents),
                    Some(false)
                );
            }
            let targets = rust_crate_targets(
                [(PathBuf::from("src/lib.rs"), Oid::zero())],
                vec![RustSelectedManifestMount::from_source("Cargo.toml", &manifest).unwrap()],
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let target = targets
                .iter()
                .find(|target| target.name == "root")
                .expect("root discovered");
            assert_eq!(
                target.inventory_complete, complete,
                "{manifest}: {target:?}"
            );
        }
    }

    #[test]
    fn crate_inventory_uses_test_dependencies_and_same_package_library() {
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                "[workspace]\nmembers=[\"a\",\"b\"]\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "a/Cargo.toml",
                "[package]\nname=\"a\"\nedition=\"2021\"\n[dev-dependencies]\nb={path=\"../b\"}\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "b/Cargo.toml",
                "[package]\nname=\"b\"\nedition=\"2021\"\n",
            )
            .unwrap(),
        ];
        let targets = rust_crate_targets(
            [
                "a/src/lib.rs",
                "a/src/main.rs",
                "a/tests/x.rs",
                "b/src/lib.rs",
            ]
            .into_iter()
            .map(|path| (PathBuf::from(path), Oid::zero())),
            manifests,
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        assert_eq!(targets.len(), 4);
        // Acyclic dev edges remain available even in the merged library unit.
        assert!(
            targets
                .iter()
                .all(|target| target.dropped_dev_dependencies.is_empty())
        );
        for target in targets
            .iter()
            .filter(|target| target.manifest_path == Path::new("a/Cargo.toml"))
        {
            let dependencies = target
                .dependencies
                .iter()
                .map(|dependency| (dependency.extern_name.as_str(), dependency.kind))
                .collect::<Vec<_>>();
            let mut expected = vec![("b", RustCargoDependencyKind::Development)];
            if target.kind != RustCallerTargetKind::Library {
                expected.insert(0, ("a", RustCargoDependencyKind::Normal));
            }
            assert_eq!(dependencies, expected, "{target:?}");
        }
    }

    /// A registry dependency that the workspace manifest patches to a member
    /// with a matching version is that member, as Cargo builds it; a patch
    /// whose version does not satisfy the requirement leaves it external.

    #[test]
    fn crate_inventory_follows_cargo_configuration_patches_and_cfg() {
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "ws/Cargo.toml",
                "[workspace]\nmembers=[\"a\",\"b\"]\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "ws/a/Cargo.toml",
                "[package]\nname=\"a\"\nedition=\"2021\"\n[dependencies]\nb=\"0.1\"\n",
            )
            .unwrap(),
            RustSelectedManifestMount::from_source(
                "ws/b/Cargo.toml",
                "[package]\nname=\"b\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .unwrap(),
        ];
        let configuration = |source: &str| {
            RustCargoConfiguration::from_files([(
                PathBuf::from("ws/.cargo/config.toml"),
                crate::cargo_config::RustCargoConfigDocument::from_source_bytes(source.as_bytes())
                    .unwrap(),
            )])
        };
        let targets = |configuration: &RustCargoConfiguration| {
            rust_crate_targets(
                ["ws/a/src/lib.rs", "ws/b/src/lib.rs"]
                    .into_iter()
                    .map(|path| (PathBuf::from(path), Oid::zero())),
                manifests.clone(),
                configuration,
            )
            .unwrap()
        };
        let route = |targets: &[RustCrateTarget]| {
            let a = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("ws/a/Cargo.toml"))
                .expect("a has a library target");
            a.dependencies[0].manifest_path.clone()
        };

        let unconfigured = targets(&RustCargoConfiguration::default());
        assert_eq!(route(&unconfigured), None, "b stays a registry dependency");
        assert!(
            unconfigured
                .iter()
                .all(|target| !target.cfg_atoms.contains("fast"))
        );

        let configured = targets(&configuration(
            "[build]\ntarget = \"wasm32-unknown-unknown\"\nrustflags = [\"--cfg\", \"fast\"]\n\
             [patch.crates-io]\nb = { path = \"b\" }\n",
        ));
        assert_eq!(route(&configured), Some(PathBuf::from("ws/b/Cargo.toml")));
        for target in &configured {
            assert!(target.cfg_atoms.contains("fast"), "{target:?}");
            assert!(
                target.cfg_atoms.contains("target_arch = \"wasm32\""),
                "{target:?}"
            );
            assert!(!target.cfg_atoms.contains("unix"), "{target:?}");
        }
    }

    #[test]
    fn crate_inventory_all_features_survives_missing_dependency() {
        let manifests = vec![RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname=\"root\"\nedition=\"2021\"\n[dependencies]\nmissing=\"1\"\noptional_dep={version=\"1\",optional=true}\nsecret={version=\"1\",optional=true}\n[features]\nleft=[]\nright=[]\nsuppressed=[\"dep:secret\"]\n",
        ).unwrap()];
        let targets = rust_crate_targets(
            [(PathBuf::from("src/lib.rs"), Oid::zero())],
            manifests,
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        let root = targets.iter().find(|target| target.name == "root").unwrap();
        assert_eq!(
            root.features,
            BTreeSet::from([
                "left".into(),
                "right".into(),
                "suppressed".into(),
                "optional_dep".into(),
            ])
        );
        assert!(
            !root.inventory_complete,
            "missing dependency inventory: {root:?}"
        );
        assert!(
            !root
                .cfg_atoms
                .contains(crate::cfg::INCOMPLETE_FEATURES_ATOM)
        );
        let atoms = merge_rust_configuration_atoms(&root.cfg_atoms, &root.features);
        assert_eq!(
            crate::cfg::crate_activation(
                &atoms,
                &RustCfgCondition::Atom("feature = \"absent\"".into())
            ),
            RustSelectedActivation::Inactive
        );
        assert_eq!(
            crate::cfg::crate_activation(&atoms, &RustCfgCondition::Atom("loom".into())),
            RustSelectedActivation::Unknown
        );
    }

    /// #12748: an unknown Cargo configuration acquisition must not turn
    /// `cfg(test)` or `cfg(debug_assertions)` into certain falsehoods. An atom
    /// is unknown there exactly when its known derivation reads configuration.
    /// The known derivation gives `test` and `debug_assertions` to every
    /// non-build, non-host target (a lib target included), so the unknown
    /// derivation must agree target by target.
    #[test]
    #[hardwon(
        "#12748: unknown Cargo configuration acquisition made cfg(test) certainly inactive in every target"
    )]
    fn unknown_acquisition_keeps_configuration_free_atoms_and_unknowns_the_rest() {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname = \"app\"\nedition = \"2021\"\n",
        )
        .unwrap();
        let targets = |configuration: &RustCargoConfiguration| {
            rust_crate_targets(
                ["src/lib.rs", "tests/x.rs"]
                    .into_iter()
                    .map(|path| (PathBuf::from(path), Oid::zero())),
                vec![manifest.clone()],
                configuration,
            )
            .unwrap()
        };
        let known = targets(&RustCargoConfiguration::default());
        let unknown = targets(&RustCargoConfiguration::unknown_acquired());
        let activation = |atoms: &BTreeSet<String>, condition: &RustCfgCondition| {
            crate::cfg::crate_activation(atoms, condition)
        };
        let atom_condition = |atom: &str| RustCfgCondition::Atom(atom.to_string());
        let target_os_condition = |value: &str| {
            RustCfgCondition::Expression(
                vec![RustCfgInstruction::KeyValue {
                    key: "target_os".into(),
                    value: value.into(),
                }]
                .into_boxed_slice(),
            )
        };
        // A target value is a KeyValue predicate; as a bare atom it is
        // Unknown outside the host whose value it names.
        let (host_os, _) =
            crate::cargo_config::builtin_target_platform(crate::cargo_config::host_target_triple())
                .expect("the host triple is a built-in target");
        let other_os = if host_os == "linux" { "macos" } else { "linux" };
        for kind in [RustCallerTargetKind::Library, RustCallerTargetKind::Test] {
            let known = known.iter().find(|target| target.kind == kind).unwrap();
            let unknown = unknown.iter().find(|target| target.kind == kind).unwrap();
            for atom in ["test", "debug_assertions"] {
                assert_eq!(
                    activation(&known.cfg_atoms, &atom_condition(atom)),
                    RustSelectedActivation::Active
                );
                assert_eq!(
                    activation(&unknown.cfg_atoms, &atom_condition(atom)),
                    activation(&known.cfg_atoms, &atom_condition(atom)),
                    "{kind:?} {atom}: {:?}",
                    unknown.cfg_atoms
                );
            }
            // The known derivation reads build.target to describe the target,
            // so the unknown one cannot say what the target is.
            for atom in ["unix", "windows"] {
                assert_ne!(
                    activation(&known.cfg_atoms, &atom_condition(atom)),
                    RustSelectedActivation::Unknown,
                    "{atom}"
                );
                assert_eq!(
                    activation(&unknown.cfg_atoms, &atom_condition(atom)),
                    RustSelectedActivation::Unknown,
                    "{kind:?} {atom}: {:?}",
                    unknown.cfg_atoms
                );
            }
            assert_eq!(
                activation(&known.cfg_atoms, &target_os_condition(host_os)),
                RustSelectedActivation::Active,
                "host target_os = {host_os:?}: {:?}",
                known.cfg_atoms
            );
            assert_eq!(
                activation(&known.cfg_atoms, &target_os_condition(other_os)),
                RustSelectedActivation::Inactive,
                "other target_os = {other_os:?}: {:?}",
                known.cfg_atoms
            );
            for value in [host_os, other_os] {
                assert_eq!(
                    activation(&unknown.cfg_atoms, &target_os_condition(value)),
                    RustSelectedActivation::Unknown,
                    "{kind:?} target_os = {value:?}: {:?}",
                    unknown.cfg_atoms
                );
            }
            // Feature atoms stay unproven: the marker is in the unknown set.
            assert!(
                unknown
                    .cfg_atoms
                    .contains(crate::cfg::INCOMPLETE_FEATURES_ATOM)
            );
            // A `--cfg` rustflag reaches the known set only through
            // configuration, so the unknown set cannot say it is false.
            let flagged = RustCargoConfiguration::from_files([(
                PathBuf::from(".cargo/config.toml"),
                crate::cargo_config::RustCargoConfigDocument::from_source_bytes(
                    b"[build]\nrustflags = [\"--cfg\", \"from_rustflags\"]\n",
                )
                .unwrap(),
            )]);
            let flagged = targets(&flagged);
            let flagged = flagged.iter().find(|target| target.kind == kind).unwrap();
            assert_eq!(
                activation(&flagged.cfg_atoms, &atom_condition("from_rustflags")),
                RustSelectedActivation::Active
            );
            assert_eq!(
                activation(&unknown.cfg_atoms, &atom_condition("from_rustflags")),
                RustSelectedActivation::Unknown
            );
        }
        assert_eq!(known.len(), unknown.len());
    }

    #[test]
    #[hardwon("#14438: selected targets retain exact Cargo identities and reject nameless entries")]
    fn target_name_refactor_matches_existing_topology_rows() {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            r#"
[package]
name = "app-pkg"
edition = "2021"
build = "build.rs"
[lib]
name = "my_lib"
[[bin]]
name = "explicit-bin"
path = "src/bin/explicit.rs"
[[bin]]
name = "path-bin"
path = "src/bin/path-only.rs"
[[example]]
name = "explicit-example"
path = "examples/explicit.rs"
[[example]]
name = "path-example"
path = "examples/path-only.rs"
[[test]]
name = "explicit-test"
path = "checks/explicit.rs"
[[test]]
name = "path-test"
path = "checks/path-only.rs"
[[bench]]
name = "explicit-bench"
path = "benches/explicit.rs"
[[bench]]
name = "path-bench"
path = "benches/path-only.rs"
"#,
        )
        .unwrap();
        let files = [
            "src/lib.rs",
            "build.rs",
            "src/bin/explicit.rs",
            "src/bin/path-only.rs",
            "examples/explicit.rs",
            "examples/path-only.rs",
            "checks/explicit.rs",
            "checks/path-only.rs",
            "benches/explicit.rs",
            "benches/path-only.rs",
        ];
        let targets = rust_crate_targets(
            files
                .into_iter()
                .map(|path| (PathBuf::from(path), Oid::zero())),
            vec![manifest],
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        for (kind, path, expected) in [
            (RustCallerTargetKind::Library, "src/lib.rs", "my_lib"),
            (
                RustCallerTargetKind::Build,
                "build.rs",
                "build_script_build",
            ),
            (
                RustCallerTargetKind::Binary,
                "src/bin/explicit.rs",
                "explicit_bin",
            ),
            (
                RustCallerTargetKind::Example,
                "examples/explicit.rs",
                "explicit_example",
            ),
            (
                RustCallerTargetKind::Test,
                "checks/explicit.rs",
                "explicit_test",
            ),
            (
                RustCallerTargetKind::Bench,
                "benches/explicit.rs",
                "explicit_bench",
            ),
        ] {
            assert!(
                targets.iter().any(|target| target.kind == kind
                    && target.root_path == Path::new(path)
                    && target.name == expected),
                "{kind:?} {path}: {targets:?}"
            );
        }
        for (kind, path, name) in [
            (
                RustCallerTargetKind::Binary,
                "src/bin/path-only.rs",
                "path_bin",
            ),
            (
                RustCallerTargetKind::Example,
                "examples/path-only.rs",
                "path_example",
            ),
            (
                RustCallerTargetKind::Test,
                "checks/path-only.rs",
                "path_test",
            ),
            (
                RustCallerTargetKind::Bench,
                "benches/path-only.rs",
                "path_bench",
            ),
        ] {
            assert!(
                targets.iter().any(|target| target.kind == kind
                    && target.root_path == Path::new(path)
                    && target.name == name),
                "{kind:?} {path}: {targets:?}"
            );
        }

        let invalid = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[[test]]\npath='checks/nameless.rs'\n",
        ).unwrap();
        let gaps = &invalid
            .facts
            .package
            .as_ref()
            .unwrap()
            .target_configuration_gaps;
        assert!(
            gaps.iter().any(|gap| gap.contains("test[0] has no name")),
            "{gaps:?}"
        );
        let invalid_targets = rust_crate_targets(
            ["src/lib.rs", "checks/nameless.rs"]
                .into_iter()
                .map(|path| (PathBuf::from(path), Oid::zero())),
            vec![invalid],
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        assert!(
            !invalid_targets
                .iter()
                .any(|target| target.root_path == Path::new("checks/nameless.rs")),
            "{invalid_targets:?}"
        );
        assert!(
            invalid_targets
                .iter()
                .any(|target| !target.inventory_complete),
            "the invalid target must make discovery incomplete: {invalid_targets:?}"
        );
    }

    #[test]
    fn crate_inventory_unifies_features_and_has_one_row_per_target() {
        let manifests = vec![
            RustSelectedManifestMount::from_source("Cargo.toml", "[workspace]\nmembers = [\"a\", \"b\"]\n").unwrap(),
            RustSelectedManifestMount::from_source("a/Cargo.toml", "[package]\nname = \"a\"\nedition = \"2021\"\n[dependencies]\nb = { path = \"../b\", features = [\"on\"] }\n[[bin]]\nname = \"special\"\npath = \"src/entry.rs\"\n").unwrap(),
            RustSelectedManifestMount::from_source("b/Cargo.toml", "[package]\nname = \"b\"\nedition = \"2021\"\n[features]\ndefault = [\"base\"]\nbase = []\non = [\"transitive\"]\ntransitive = []\n").unwrap(),
        ];
        let targets = rust_crate_targets(
            [
                "a/src/lib.rs",
                "a/src/entry.rs",
                "a/tests/x.rs",
                "b/src/lib.rs",
            ]
            .into_iter()
            .map(|path| (PathBuf::from(path), Oid::zero())),
            manifests,
            &RustCargoConfiguration::default(),
        )
        .unwrap();
        assert_eq!(targets.len(), 4, "{targets:?}");
        assert!(
            targets
                .iter()
                .any(|target| target.name == "special"
                    && target.kind == RustCallerTargetKind::Binary),
            "{targets:?}"
        );
        let b = targets.iter().find(|target| target.name == "b").unwrap();
        assert_eq!(
            b.features,
            BTreeSet::from([
                "default".into(),
                "base".into(),
                "on".into(),
                "transitive".into()
            ])
        );
        assert!(b.cfg_atoms.contains("test"));
    }
    #[test]
    #[hardwon(
        "#12358: legal dev-dependency cycles forced library crates incomplete and made every Rust route partial"
    )]
    fn dev_cycles_drop_canonical_edges_without_losing_test_target_dependencies() {
        let package = |name: &str, dependencies: &str| {
            RustSelectedManifestMount::from_source(
                format!("{name}/Cargo.toml"),
                &format!(
                    "[package]\nname={name:?}\nversion=\"0.1.0\"\nedition=\"2021\"\n{dependencies}"
                ),
            )
            .unwrap()
        };
        let manifests = vec![
            RustSelectedManifestMount::from_source(
                "Cargo.toml",
                "[workspace]\nresolver='2'\nmembers=[\"a\",\"b\",\"c\"]\n",
            )
            .unwrap(),
            package(
                "a",
                "[dev-dependencies]\nb={path=\"../b\"}\nc={path=\"../c\"}\n",
            ),
            package("b", "[dependencies]\na={path=\"../a\"}\n"),
            package(
                "c",
                "[dev-dependencies]\na={path=\"../a\"}\nb={path=\"../b\"}\n",
            ),
        ];
        let paths = [
            "a/src/lib.rs",
            "a/tests/check.rs",
            "b/src/lib.rs",
            "c/src/lib.rs",
        ];
        let inventory = |manifests| {
            rust_crate_targets(
                paths.iter().map(|path| (PathBuf::from(path), Oid::zero())),
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap()
        };
        let first = inventory(manifests.clone());
        let mut reversed = manifests;
        reversed.reverse();
        let second = inventory(reversed);
        let normalized = |targets: &[RustCrateTarget]| {
            let mut dropped = targets
                .iter()
                .flat_map(|target| {
                    target.dropped_dev_dependencies.iter().map(|gap| {
                        (
                            gap.from_manifest.clone(),
                            gap.to_manifest.clone(),
                            gap.extern_name.clone(),
                        )
                    })
                })
                .collect::<Vec<_>>();
            dropped.sort();
            dropped
        };
        assert_eq!(normalized(&first), normalized(&second));
        assert_eq!(
            normalized(&first),
            vec![
                (
                    PathBuf::from("a/Cargo.toml"),
                    PathBuf::from("b/Cargo.toml"),
                    "b".into()
                ),
                (
                    PathBuf::from("c/Cargo.toml"),
                    PathBuf::from("a/Cargo.toml"),
                    "a".into()
                ),
                (
                    PathBuf::from("c/Cargo.toml"),
                    PathBuf::from("b/Cargo.toml"),
                    "b".into()
                )
            ]
        );
        assert!(first.iter().all(|target| target.inventory_complete));
        let test = first
            .iter()
            .find(|target| target.kind == RustCallerTargetKind::Test)
            .unwrap();
        assert!(
            test.dependencies
                .iter()
                .any(|dependency| dependency.extern_name == "b")
        );
        assert!(test.dropped_dev_dependencies.is_empty());
        let b = first.iter().find(|target| target.name == "b").unwrap();
        assert!(
            b.dependencies
                .iter()
                .any(|dependency| dependency.extern_name == "a")
        );
    }
}
