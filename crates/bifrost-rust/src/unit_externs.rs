//! Per-unit effective extern-name set and standard-root certificate (#16694).
//!
//! Cargo binds a dependency under its key when it is renamed and under its
//! declared (or default) library name otherwise. A unit whose effective
//! extern-name set contains a sysroot name (`core`, `std`, `alloc`,
//! `proc_macro`, `test`) may bind a dependency to a sysroot crate, so its
//! standard-root proofs must stop. This module is the one definition of that
//! set and of the certificate: #16691 extends the recorded-name source rather
//! than reimplementing the names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::cargo_config::RustCargoConfiguration;
use crate::cargo_lock_identity::{
    CargoLockAssociation, CargoLockAssociationKey, CargoLockAssociations, CargoLockChecksum,
    CargoLockSourceKind,
};
use crate::cargo_manifest::normalize_crate_name;
use crate::selected_context::{
    RustCallerTargetKind, RustCargoDependencyKind, RustCrateDependency, RustSelectedManifestMount,
};

/// Names Cargo reserves for the standard crates and the test harness.
pub const STANDARD_ROOT_EXTERN_NAMES: [&str; 5] = ["alloc", "core", "proc_macro", "std", "test"];

/// P3's plain projection of one Cargo.lock, filled by rust-analysis's existing
/// decoder. `None` never proves a name; entries are sorted and unique by
/// (name, version).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RustLockPackages {
    packages: Vec<RustLockPackage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustLockPackage {
    pub name: String,
    pub version: String,
    pub source_kind: CargoLockSourceKind,
    pub checksum: CargoLockChecksum,
}

/// One declaration identity: the dependency key, its table kind and its target
/// predicate. Mutually exclusive target tables can reuse a key.
pub type RustDependencyEdgeKey = (String, RustCargoDependencyKind, Option<String>);

impl RustLockPackages {
    pub fn new(mut packages: Vec<RustLockPackage>) -> Self {
        packages.sort_by(|left, right| {
            (left.name.as_str(), left.version.as_str())
                .cmp(&(right.name.as_str(), right.version.as_str()))
        });
        packages.dedup_by(|left, right| left.name == right.name && left.version == right.version);
        Self { packages }
    }

    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

/// PR B's merged reaching-root rustflags facts, fed into the same helper. It is
/// per reaching root and per NAME, never an any-extern boolean; the Alloc
/// certificate PR stacks on this type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RustReachingRustflagsExtern {
    roots: BTreeMap<PathBuf, RustReachingRootRustflags>,
    /// Roots whose reaching configuration set is incomplete (Provider).
    pub incomplete_roots: BTreeSet<PathBuf>,
}

/// One reaching root's parsed extern facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RustReachingRootRustflags {
    /// Every parsed `--extern NAME` from this root, NAME only.
    pub extern_names: BTreeSet<String>,
    /// The root carries `--sysroot`/`--sysroot` (reported as Provider).
    pub sysroot: bool,
    /// The root's extern spelling cannot be classified (Provider).
    pub unparseable: bool,
}

impl RustReachingRustflagsExtern {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, root: PathBuf, facts: RustReachingRootRustflags) {
        self.roots.insert(root, facts);
    }

    pub fn roots(&self) -> impl Iterator<Item = (&Path, &RustReachingRootRustflags)> {
        self.roots
            .iter()
            .map(|(root, facts)| (root.as_path(), facts))
    }

    pub fn extern_names(&self) -> impl Iterator<Item = &str> {
        self.roots
            .values()
            .flat_map(|facts| facts.extern_names.iter().map(String::as_str))
    }

    pub fn sysroot_roots(&self) -> impl Iterator<Item = &Path> {
        self.roots
            .iter()
            .filter_map(|(root, facts)| facts.sysroot.then_some(root.as_path()))
    }

    pub fn unparseable_roots(&self) -> impl Iterator<Item = &Path> {
        self.roots
            .iter()
            .filter_map(|(root, facts)| facts.unparseable.then_some(root.as_path()))
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty() && self.incomplete_roots.is_empty()
    }
}

/// Gaps that could hide a sysroot name. Anything that cannot is not a gap.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustUnitExternGap {
    /// An unrenamed registry dependency has no readable manifest, so its
    /// package-derived extern name may differ from its actual library name.
    AssumedRegistryLibraryName { key: String, package: String },
    /// An unrenamed path or git dependency whose manifest is unreadable: its
    /// declared or default library name could be a sysroot name.
    UnreadableUnrenamedPathOrGit { key: String, package: String },
    /// An inherited `{ workspace = true }` path/git entry the workspace does
    /// not resolve, so its rename and library name are unknown.
    UnresolvedInheritedPathOrGit { key: String },
    /// A `[patch]`/`[replace]`/paths override names the dependency and its
    /// replacement cannot be resolved.
    UnresolvedOverrideNamesDependency { key: String },
    /// A reaching-root extern flag spelling that cannot be classified.
    UnparseableExternFlag { root: PathBuf },
    /// A reaching-root configuration set that is incomplete.
    IncompleteReachingSet { root: PathBuf },
    /// A sysroot-named optional dependency whose feature activation is unknown.
    FeaturesIncompleteForSysroot { key: String },
    /// A reaching root carries `--sysroot` (reported as Provider, C6).
    SysrootFlag { root: PathBuf },
    /// The unit configuration acquisition failed (`standard_root_gaps` None).
    ConfigurationUnavailable { directory: PathBuf },
    /// Recorded Cargo configuration contains a gap that can change rustc's
    /// effective extern names or standard-root selection.
    ConfigurationGap {
        directory: PathBuf,
        gap: crate::cargo_config::RustStandardRootConfigGap,
    },
    /// A lock association could not select a unique dependency edge.
    AmbiguousLockAssociation { key: String },
}

/// The effective extern-name superset and the only gaps that can hide a
/// sysroot name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RustUnitExternNames {
    pub names: BTreeSet<String>,
    pub missing: Vec<RustUnitExternGap>,
    /// Optional sysroot-named dependencies excluded because activation is off.
    pub inactive_optional: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RustUnitCertificate {
    #[default]
    Certified,
    Uncertified(RustUnitUncertifiedCause),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustUnitUncertifiedCause {
    Content { name: String },
    Provider(RustUnitExternGap),
}

/// Where a dependency library name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustDependencyNameOrigin {
    /// The name was recorded (selected manifest or lock entry identity).
    Recorded,
    /// Only the declaration key is known; absence proofs must not close.
    Unrecorded,
}

/// #16691's per-dependency record, plain data (no store types, no serde).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustRecordedDependencyName {
    pub library_name: Option<String>,
    pub name_origin: RustDependencyNameOrigin,
    pub source_kind: CargoLockSourceKind,
    pub source: Option<String>,
    pub checksum: CargoLockChecksum,
    pub completeness: RustDependencyNameCompleteness,
}

impl RustRecordedDependencyName {
    pub fn unrecorded() -> Self {
        Self {
            library_name: None,
            name_origin: RustDependencyNameOrigin::Unrecorded,
            source_kind: CargoLockSourceKind::Unknown,
            source: None,
            checksum: CargoLockChecksum::Missing,
            completeness: RustDependencyNameCompleteness::default(),
        }
    }
}

/// Per-kind completeness of the recorded-name source.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RustDependencyNameCompleteness {
    pub normal: bool,
    pub development: bool,
    pub build: bool,
}

/// #16691's recorded library-name source. B1 consumes the name and origin only;
/// source/checksum/completeness pass through for #16691's own consumers.
pub trait RustRecordedDependencyNames {
    fn recorded(
        &self,
        key: &str,
        kind: RustCargoDependencyKind,
        manifest: Option<&RustSelectedManifestMount>,
        lock: Option<&RustLockPackage>,
    ) -> RustRecordedDependencyName;
}

pub struct NoRecordedDependencyNames;

impl RustRecordedDependencyNames for NoRecordedDependencyNames {
    fn recorded(
        &self,
        _key: &str,
        _kind: RustCargoDependencyKind,
        _manifest: Option<&RustSelectedManifestMount>,
        _lock: Option<&RustLockPackage>,
    ) -> RustRecordedDependencyName {
        RustRecordedDependencyName::unrecorded()
    }
}

/// Where one dependency's effective extern name came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustExternNameSource {
    InlineRename,
    SelectedManifestLib,
    SelectedManifestPackageName,
    /// The inventory resolved this dependency's effective name (for example an
    /// inherited [workspace.dependencies] package rename).
    ResolvedInventory,
    Recorded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustExternNameAssumption {
    RegistryManifestUnavailable,
}

/// Typed completeness of one dependency's effective extern name. `Assumed`
/// stays distinguishable: the user's registry rule and P1's residual depend on
/// it, and absence proofs must not treat it as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustExternNameCompleteness {
    Known(RustExternNameSource),
    Assumed(RustExternNameAssumption),
    Unknown(RustUnitExternGap),
}

/// The effective extern name of one dependency, with typed completeness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustDependencyExternName {
    pub name: String,
    pub completeness: RustExternNameCompleteness,
}

/// Plain per-dependency input for the shared name rule. Callers resolve the
/// readable manifest (when any) and the lock/spec source kind; this function
/// owns the name and completeness decision.
pub struct RustDependencyExternInput<'a> {
    pub key: &'a str,
    pub package_name: &'a str,
    pub renamed: bool,
    pub workspace_inherited: bool,
    pub source_kind: CargoLockSourceKind,
    pub manifest_library_name: Option<&'a str>,
    pub manifest_library_explicit: bool,
    pub recorded_library_name: Option<&'a str>,
    /// The inventory's resolved effective name for an inherited workspace entry.
    pub resolved_extern_name: Option<&'a str>,
}

/// The one per-dependency effective extern-name rule: a known rename gives the
/// key; a recorded name wins next; then a selected/readable manifest's lib name
/// or the package name with `-` -> `_`; an unrenamed registry dependency with no
/// manifest is Assumed; an unrenamed path/git without a readable manifest or an
/// unresolved inherited entry is Unknown.
pub fn rust_dependency_extern_name(
    input: &RustDependencyExternInput<'_>,
) -> RustDependencyExternName {
    let key = normalize_crate_name(input.key);
    if input.renamed {
        return RustDependencyExternName {
            name: key,
            completeness: RustExternNameCompleteness::Known(RustExternNameSource::InlineRename),
        };
    }
    if input.workspace_inherited
        && let Some(resolved) = input.resolved_extern_name
    {
        return RustDependencyExternName {
            name: normalize_crate_name(resolved),
            completeness: RustExternNameCompleteness::Known(
                RustExternNameSource::ResolvedInventory,
            ),
        };
    }
    if let Some(recorded) = input.recorded_library_name {
        return RustDependencyExternName {
            name: normalize_crate_name(recorded),
            completeness: RustExternNameCompleteness::Known(RustExternNameSource::Recorded),
        };
    }
    if let Some(library) = input.manifest_library_name {
        let source = if input.manifest_library_explicit {
            RustExternNameSource::SelectedManifestLib
        } else {
            RustExternNameSource::SelectedManifestPackageName
        };
        return RustDependencyExternName {
            name: normalize_crate_name(library),
            completeness: RustExternNameCompleteness::Known(source),
        };
    }
    if input.workspace_inherited {
        return RustDependencyExternName {
            name: key.clone(),
            completeness: RustExternNameCompleteness::Unknown(
                RustUnitExternGap::UnresolvedInheritedPathOrGit { key },
            ),
        };
    }
    match input.source_kind {
        CargoLockSourceKind::CratesIo | CargoLockSourceKind::AlternativeRegistry => {
            RustDependencyExternName {
                name: normalize_crate_name(input.package_name),
                completeness: RustExternNameCompleteness::Assumed(
                    RustExternNameAssumption::RegistryManifestUnavailable,
                ),
            }
        }
        CargoLockSourceKind::Path | CargoLockSourceKind::Git | CargoLockSourceKind::Unknown => {
            RustDependencyExternName {
                name: key.clone(),
                completeness: RustExternNameCompleteness::Unknown(
                    RustUnitExternGap::UnreadableUnrenamedPathOrGit {
                        key,
                        package: input.package_name.to_owned(),
                    },
                ),
            }
        }
    }
}

/// One unit's declared facts, gathered where Cargo target inventory and
/// manifests are both available. The certificate remains a pure function.
pub struct RustUnitExternInput<'a> {
    pub target_kind: RustCallerTargetKind,
    pub package: &'a RustSelectedManifestMount,
    pub manifests: &'a BTreeMap<PathBuf, RustSelectedManifestMount>,
    pub dependencies: &'a [RustCrateDependency],
    pub features: &'a BTreeSet<String>,
    /// Optional dependencies the inventory's strong/weak feature handling
    /// activated.
    pub enabled_dependencies: &'a BTreeSet<String>,
    pub features_complete: bool,
    /// Exact lock identities keyed by the declaration's own edge.
    pub lock_packages: &'a CargoLockAssociations,
    /// Cargo build roots whose configurations can reach this unit.
    pub build_roots: &'a [PathBuf],
    pub configuration: &'a RustCargoConfiguration,
    pub reaching_rustflags: &'a RustReachingRustflagsExtern,
    pub recorded_names: &'a dyn RustRecordedDependencyNames,
}

/// Compute the unit's effective extern-name superset (C1, C2, G1-G5, A1, A2,
/// C4-C7). Pure: it records nothing; the proof consumer records the stop.
pub fn rust_unit_effective_extern_names(input: &RustUnitExternInput<'_>) -> RustUnitExternNames {
    let target_kind = input.target_kind;
    let package = input.package;
    let manifests = input.manifests;
    let configuration = input.configuration;
    let reaching_rustflags = input.reaching_rustflags;
    let recorded_names = input.recorded_names;
    let target = input;
    let mut result = RustUnitExternNames::default();
    result
        .names
        .extend(reaching_rustflags.extern_names().map(str::to_owned));
    for root in reaching_rustflags.unparseable_roots() {
        result
            .missing
            .push(RustUnitExternGap::UnparseableExternFlag {
                root: root.to_path_buf(),
            });
    }
    for root in &reaching_rustflags.incomplete_roots {
        result
            .missing
            .push(RustUnitExternGap::IncompleteReachingSet { root: root.clone() });
    }
    for root in reaching_rustflags.sysroot_roots() {
        result.missing.push(RustUnitExternGap::SysrootFlag {
            root: root.to_path_buf(),
        });
    }
    // G2: a bin/test/example/bench gets the package's own lib as `--extern`.
    if matches!(
        target_kind,
        RustCallerTargetKind::Binary
            | RustCallerTargetKind::Example
            | RustCallerTargetKind::Test
            | RustCallerTargetKind::Bench
    ) && let Some(package_facts) = &package.facts.package
        && package_has_library(package_facts)
    {
        result
            .names
            .insert(normalize_crate_name(&package_facts.library_name));
    }
    let owner_directory = package
        .relative_path
        .parent()
        .unwrap_or(Path::new(""))
        .to_path_buf();
    match configuration.standard_root_gaps(&owner_directory) {
        Some(gaps) if !gaps.is_empty() => {
            result.missing.extend(gaps.into_iter().map(|gap| {
                RustUnitExternGap::ConfigurationGap {
                    directory: owner_directory.clone(),
                    gap,
                }
            }));
        }
        Some(_) => {}
        None => result
            .missing
            .push(RustUnitExternGap::ConfigurationUnavailable {
                directory: owner_directory.clone(),
            }),
    }
    if input.build_roots.is_empty() {
        result
            .missing
            .push(RustUnitExternGap::IncompleteReachingSet {
                root: owner_directory.clone(),
            });
    }
    let cargo_manifests: brokk_bifrost_core::hash::HashMap<_, _> = manifests
        .values()
        .map(|mount| {
            (
                mount
                    .relative_path
                    .parent()
                    .unwrap_or(Path::new(""))
                    .to_path_buf(),
                mount.document().clone(),
            )
        })
        .collect();
    // Each build root's patch tables are shared by every dependency in this
    // unit. Build the manifest/configuration indexes only on first use.
    let mut patch_indexes = BTreeMap::new();
    for fact in &package.facts.dependencies {
        if !crate::selected_context::dependency_available(
            fact.kind,
            target_kind,
            target_kind != RustCallerTargetKind::Build,
        ) {
            continue;
        }
        let spec = fact.source_value(package.document());
        // Cargo reads `optional` and `features` from the member declaration,
        // but an inherited dependency's source, `path` and `package` come from
        // the `[workspace.dependencies]` entry; a member-level `package` beside
        // `workspace = true` is an unused key. Without a readable, well-typed
        // workspace entry there is no effective specification, so no rename
        // or path source is proven and every source-dependent gap stays.
        let effective = crate::cargo_routes::cargo_dependency_value(
            Path::new(""),
            &owner_directory,
            package.document(),
            &fact.manifest_name,
            spec,
            &cargo_manifests,
        )
        .map(|(value, _)| value)
        .filter(|value| {
            fact.workspace_inherited
                || crate::selected_context::validate_dependency_entry(&fact.manifest_name, value)
                    .is_ok()
        });
        let explicit_package = effective
            .and_then(|value| value.get("package"))
            .and_then(toml::Value::as_str);
        let path_dependency = effective.is_some_and(|value| value.get("path").is_some());
        let package_name = explicit_package
            .unwrap_or(fact.manifest_name.as_str())
            .to_owned();
        let optional = spec
            .get("optional")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        let key_raw = fact.manifest_name.clone();
        let key = normalize_crate_name(&key_raw);
        let predicate = fact.target_predicate.clone();
        let edge = input.dependencies.iter().find(|dependency| {
            dependency.kind == fact.kind
                && dependency.key == key_raw
                && dependency.target_predicate == predicate
        });
        let readable = edge
            .and_then(|dependency| dependency.manifest_path.as_ref())
            .and_then(|path| manifests.get(path));
        let association_key = CargoLockAssociationKey {
            owner_manifest: package.relative_path.clone(),
            owner_manifest_oid: package.content_oid,
            dependency_key: key_raw.clone(),
            dependency_kind: fact.kind,
            target_predicate: predicate,
        };
        let association = input.lock_packages.get(&association_key);
        if matches!(
            association,
            Some(
                CargoLockAssociation::AmbiguousOwner
                    | CargoLockAssociation::AmbiguousEdge
                    | CargoLockAssociation::ConditionalAmbiguity
            )
        ) {
            result
                .missing
                .push(RustUnitExternGap::AmbiguousLockAssociation { key: key.clone() });
        }
        let lock_projection = match association {
            Some(CargoLockAssociation::LocalPatch { package, .. }) => Some(RustLockPackage {
                name: package.name.clone(),
                version: package.version.clone(),
                source_kind: package.source_kind,
                checksum: package.checksum.clone(),
            }),
            _ => None,
        };
        let lock_entry = lock_projection.as_ref();
        let source_kind = lock_entry
            .map(|package| package.source_kind)
            .unwrap_or_else(|| effective.map_or(CargoLockSourceKind::Unknown, spec_source_kind));
        let recorded = recorded_names.recorded(&key_raw, fact.kind, readable, lock_entry);
        let recorded_name = (recorded.name_origin == RustDependencyNameOrigin::Recorded)
            .then_some(recorded.library_name.as_deref())
            .flatten();
        let resolved_name = fact
            .workspace_inherited
            .then(|| {
                edge.filter(|dependency| dependency.extern_name_gap.is_none())
                    .map(|dependency| dependency.extern_name.as_str())
            })
            .flatten();
        // Mounting validates only member tables, so the crate inventory, which
        // resolves the inherited entry, is the authority for an inherited
        // dependency: its rename or path source proves nothing unless the
        // inventory resolved the edge.
        let renamed = !fact.workspace_inherited && explicit_package.is_some();
        let source_proven = if fact.workspace_inherited {
            resolved_name.is_some() && (explicit_package.is_some() || path_dependency)
        } else {
            renamed || path_dependency
        };
        let manifest_library = readable
            .and_then(|manifest| manifest.facts.package.as_ref())
            .map(|package| {
                (
                    package.library_name.as_str(),
                    package.automatic_targets.library_explicit,
                )
            });
        let dep_name = rust_dependency_extern_name(&RustDependencyExternInput {
            key: &key_raw,
            package_name: &package_name,
            renamed,
            workspace_inherited: fact.workspace_inherited,
            source_kind,
            manifest_library_name: manifest_library.map(|(name, _)| name),
            manifest_library_explicit: manifest_library.is_some_and(|(_, explicit)| explicit),
            recorded_library_name: recorded_name,
            resolved_extern_name: resolved_name,
        });
        // A1: the key is in the superset, except that a reserved key follows
        // C2's activation rule for an optional dependency.
        let reserved_key = STANDARD_ROOT_EXTERN_NAMES.contains(&key.as_str());
        if !optional || !reserved_key {
            result.names.insert(key.clone());
        } else {
            match optional_enabled(input, &key_raw) {
                Some(true) => {
                    result.names.insert(key.clone());
                }
                Some(false) => result.inactive_optional.push(key.clone()),
                None => result
                    .missing
                    .push(RustUnitExternGap::FeaturesIncompleteForSysroot { key: key.clone() }),
            }
        }
        match &dep_name.completeness {
            RustExternNameCompleteness::Known(_) => {
                insert_name(
                    &mut result,
                    &dep_name.name,
                    optional,
                    key_raw.clone(),
                    target,
                );
            }
            RustExternNameCompleteness::Assumed(
                RustExternNameAssumption::RegistryManifestUnavailable,
            ) => {
                insert_name(
                    &mut result,
                    &dep_name.name,
                    optional,
                    key_raw.clone(),
                    target,
                );
                result
                    .missing
                    .push(RustUnitExternGap::AssumedRegistryLibraryName {
                        key: key.clone(),
                        package: package_name.clone(),
                    });
            }
            RustExternNameCompleteness::Unknown(gap) => result.missing.push(gap.clone()),
        }
        if !source_proven
            && input.build_roots.iter().any(|root| {
                let root_manifest = cargo_manifests.get(root);
                let (manifest_patches, configured, config_gap) = patch_indexes.entry(root.clone()).or_insert_with(|| {
                    let manifest_patches = crate::cargo_config::RustCargoManifestPatchIndex::new(
                        root_manifest.and_then(|m| m.get("patch")),
                        &mut || Ok::<(), std::convert::Infallible>(()),
                    ).unwrap();
                    let configured = configuration.patch_index(root, &mut || Ok::<(), std::convert::Infallible>(())).unwrap();
                    let local = configured.local_directories(Path::new(""), &mut || Ok::<(), std::convert::Infallible>(())).unwrap();
                    let config_gap = local.incomplete.is_some() || local.unknown_path_base;
                    (manifest_patches, configured, config_gap)
                });
                let mut sources: Vec<_> = manifest_patches.sources().map(|(key, _)| key.clone()).collect();
                if sources.is_empty()
                    && root_manifest.and_then(|m| m.get("patch")).and_then(toml::Value::as_table).is_none()
                {
                    sources.push(crate::cargo_config::patch_source_key("crates-io"));
                }
                !configuration.preserves_registry_package(root, &package_name)
                    || *config_gap
                    || configuration.standard_root_gaps(root).is_none_or(|gaps| gaps.iter().any(|gap| matches!(gap,
                        crate::cargo_config::RustStandardRootConfigGap::Replace
                        | crate::cargo_config::RustStandardRootConfigGap::PathsOverride
                        | crate::cargo_config::RustStandardRootConfigGap::UnclassifiedConfiguration
                        | crate::cargo_config::RustStandardRootConfigGap::MalformedConfiguration(_)
                        | crate::cargo_config::RustStandardRootConfigGap::ExternalConfigurationNotModeled { .. }
                    )))
                    || root_manifest.is_some_and(|m| m.get("replace").is_some())
                    || sources.into_iter().any(|source| {
                        configured.uncertain(&source)
                            || manifest_patches.unclassifiable(&source)
                            || configured.patches(&source).any(|patch| {
                                patch.name == package_name
                                    || patch.entry.get("package").is_some_and(|value| {
                                        value.as_str().is_none_or(|name| name == package_name)
                                    })
                            })
                            || manifest_patches.get(&source).and_then(toml::Value::as_table)
                                .into_iter().flatten()
                                .filter(|(name, _)| !configured.contains(&source, name))
                                .any(|(name, patch)| patch.as_table().is_some_and(|entry| {
                                    *name == package_name || entry.get("package").is_some_and(|value| {
                                        value.as_str().is_none_or(|name| name == package_name)
                                    })
                                }))
                    })
            })
        {
            result
                .missing
                .push(RustUnitExternGap::UnresolvedOverrideNamesDependency { key: key.clone() });
        }
    }
    result.missing.sort();
    result.missing.dedup();
    result.inactive_optional.sort();
    result.inactive_optional.dedup();
    result
}

/// C2: a definite sysroot name is Content and outranks any Provider gap.
pub fn rust_unit_standard_root_certificate(names: &RustUnitExternNames) -> RustUnitCertificate {
    if let Some(name) = names
        .names
        .iter()
        .find(|name| STANDARD_ROOT_EXTERN_NAMES.contains(&name.as_str()))
    {
        return RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content {
            name: name.clone(),
        });
    }
    if let Some(gap) = names.missing.first() {
        return RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(gap.clone()));
    }
    RustUnitCertificate::Certified
}

fn package_has_library(package: &crate::selected_context::RustCargoPackageFact) -> bool {
    package
        .explicit_targets
        .iter()
        .any(|target| target.kind == RustCallerTargetKind::Library)
        || package.automatic_targets.library != Some(false)
}

fn spec_source_kind(spec: &toml::Value) -> CargoLockSourceKind {
    if spec.get("git").is_some() {
        CargoLockSourceKind::Git
    } else if spec.get("path").is_some() {
        CargoLockSourceKind::Path
    } else if spec.get("registry").is_some() {
        CargoLockSourceKind::AlternativeRegistry
    } else {
        CargoLockSourceKind::CratesIo
    }
}

fn insert_name(
    result: &mut RustUnitExternNames,
    name: &str,
    optional: bool,
    key: String,
    input: &RustUnitExternInput<'_>,
) {
    let name = normalize_crate_name(name);
    if !STANDARD_ROOT_EXTERN_NAMES.contains(&name.as_str()) || !optional {
        result.names.insert(name);
        return;
    }
    match optional_enabled(input, &key) {
        Some(true) => {
            result.names.insert(name);
        }
        Some(false) => result.inactive_optional.push(name),
        None => result
            .missing
            .push(RustUnitExternGap::FeaturesIncompleteForSysroot { key }),
    }
}

/// Activation is consulted only for a sysroot-named optional dependency.
fn optional_enabled(input: &RustUnitExternInput<'_>, key: &str) -> Option<bool> {
    if input.enabled_dependencies.contains(key) {
        Some(true)
    } else if input.features_complete {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cargo_config::RustCargoConfiguration;
    use crate::selected_context::{
        RustCallerTargetKind, RustCargoDependencyKind, RustCrateDependency,
        RustSelectedManifestMount,
    };
    use std::collections::{BTreeMap, BTreeSet};

    fn mount(path: &str, source: &str) -> RustSelectedManifestMount {
        RustSelectedManifestMount::from_source(path, source).unwrap()
    }

    fn recorded_config_with_local_document(
        directory: &Path,
        path: &Path,
        source: &[u8],
    ) -> RustCargoConfiguration {
        use crate::cargo_config::acquired::{
            RustCargoAcquiredConfigView, RustCargoConfigOwnerFacts, RustCargoLocalInputRef,
            RustCargoLocalLayerRef,
        };
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source).unwrap();
        let layer = RustCargoLocalLayerRef {
            path: path.to_path_buf(),
            base: directory.to_path_buf(),
        };
        let view = RustCargoAcquiredConfigView {
            owners: [(
                directory.to_path_buf(),
                RustCargoConfigOwnerFacts {
                    workspace: directory.to_path_buf(),
                    targets: Vec::new(),
                    target_configured: false,
                    target_defining: Vec::new(),
                    target_unsupported: false,
                    build_mode: crate::cargo_config::RustStdlibBuildMode::Prebuilt,
                    cfg_atoms: BTreeSet::new(),
                    host_cfg_atoms: BTreeSet::new(),
                    has_extern_flags: false,
                    source_effect: crate::cargo_config::RustCargoConfigSourceEffect::Preserves,
                    complete: true,
                    external_source_unresolved: false,
                    local_layers: vec![layer],
                },
            )]
            .into_iter()
            .collect(),
            local_inputs: [(
                path.to_path_buf(),
                RustCargoLocalInputRef {
                    oid,
                    present: Some(true),
                },
            )]
            .into_iter()
            .collect(),
            reads: Vec::new(),
            complete: true,
            ..RustCargoAcquiredConfigView::default()
        };
        RustCargoConfiguration::from_acquired_view(&view, [(path, oid, Some(true), source)])
    }

    fn dep(key: &str, extern_name: &str, manifest_path: Option<&str>) -> RustCrateDependency {
        RustCrateDependency {
            extern_name: extern_name.to_owned(),
            extern_name_gap: None,
            key: key.to_owned(),
            kind: RustCargoDependencyKind::Normal,
            target_predicate: None,
            manifest_path: manifest_path.map(PathBuf::from),
        }
    }

    fn certificate(
        member: &str,
        plain: Option<&str>,
        dependencies: &[RustCrateDependency],
        reaching: &RustReachingRustflagsExtern,
    ) -> RustUnitCertificate {
        let manifests = [("app/Cargo.toml", member)]
            .into_iter()
            .chain(plain.map(|source| ("plain/Cargo.toml", source)))
            .map(|(path, source)| (PathBuf::from(path), mount(path, source)))
            .collect::<BTreeMap<_, _>>();
        let package = &manifests[Path::new("app/Cargo.toml")];
        let names = rust_unit_effective_extern_names(&RustUnitExternInput {
            target_kind: RustCallerTargetKind::Library,
            package,
            manifests: &manifests,
            dependencies,
            features: &BTreeSet::new(),
            enabled_dependencies: &BTreeSet::new(),
            features_complete: true,
            lock_packages: &CargoLockAssociations::new(),
            build_roots: &[PathBuf::from("app")],
            configuration: &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            reaching_rustflags: reaching,
            recorded_names: &NoRecordedDependencyNames,
        });
        rust_unit_standard_root_certificate(&names)
    }

    #[test]
    fn w1_inline_rename_binds_the_key() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\ncore={package='plain',path='../plain'}\n";
        let plain = "[package]\nname='plain'\nversion='0.1.0'\n";
        assert_eq!(
            certificate(
                member,
                Some(plain),
                &[dep("core", "core", Some("plain/Cargo.toml"))],
                &RustReachingRustflagsExtern::default()
            ),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content {
                name: "core".into()
            })
        );
    }

    #[test]
    fn w2_own_library_name_for_a_binary() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[lib]\nname='core'\n";
        let manifests = [("app/Cargo.toml", member)]
            .into_iter()
            .map(|(path, source)| (PathBuf::from(path), mount(path, source)))
            .collect::<BTreeMap<_, _>>();
        let package = &manifests[Path::new("app/Cargo.toml")];
        let names = rust_unit_effective_extern_names(&RustUnitExternInput {
            target_kind: RustCallerTargetKind::Binary,
            package,
            manifests: &manifests,
            dependencies: &[],
            features: &BTreeSet::new(),
            enabled_dependencies: &BTreeSet::new(),
            features_complete: true,
            lock_packages: &CargoLockAssociations::new(),
            build_roots: &[PathBuf::from("app")],
            configuration: &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            reaching_rustflags: &RustReachingRustflagsExtern::default(),
            recorded_names: &NoRecordedDependencyNames,
        });
        assert_eq!(
            rust_unit_standard_root_certificate(&names),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content {
                name: "core".into()
            })
        );
    }

    #[test]
    fn w3_inherited_workspace_rename_keeps_the_key() {
        let member =
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\ncore={workspace=true}\n";
        assert_eq!(
            certificate(member, None, &[], &RustReachingRustflagsExtern::default()),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content {
                name: "core".into()
            })
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17001: an explicit package equal to std/core stays a shadow in the standard-root proof"
    )]
    fn explicit_package_equal_to_std_core_stays_a_standard_root_shadow() {
        for root_name in ["std", "core"] {
            let fake = format!("fake_{root_name}");
            let app = mount(
                "app/Cargo.toml",
                &format!(
                    "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\n{root_name}={{package='{root_name}',path='../fake'}}\n"
                ),
            );
            let shadow = mount(
                "fake/Cargo.toml",
                &format!("[package]\nname='{root_name}'\nversion='1.0.0'\n[lib]\nname='{fake}'\n"),
            );
            let targets = crate::selected_context::rust_crate_targets(
                [
                    (PathBuf::from("app/src/lib.rs"), git2::Oid::zero()),
                    (PathBuf::from("fake/src/lib.rs"), git2::Oid::zero()),
                ],
                vec![app.clone(), shadow.clone()],
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            let target = targets
                .iter()
                .find(|target| target.manifest_path == Path::new("app/Cargo.toml"))
                .expect("app has a library target");
            assert_eq!(
                target
                    .dependencies
                    .iter()
                    .map(|dependency| dependency.extern_name.as_str())
                    .collect::<Vec<_>>(),
                vec![root_name],
                "{root_name}"
            );
            let manifests = BTreeMap::from([
                (PathBuf::from("app/Cargo.toml"), app),
                (PathBuf::from("fake/Cargo.toml"), shadow),
            ]);
            let names = rust_unit_effective_extern_names(&RustUnitExternInput {
                target_kind: RustCallerTargetKind::Library,
                package: &manifests[Path::new("app/Cargo.toml")],
                manifests: &manifests,
                dependencies: &target.dependencies,
                features: &BTreeSet::new(),
                enabled_dependencies: &BTreeSet::new(),
                features_complete: true,
                lock_packages: &CargoLockAssociations::new(),
                build_roots: &[PathBuf::from("app")],
                configuration: &RustCargoConfiguration::for_test_recorded(Path::new("app")),
                reaching_rustflags: &RustReachingRustflagsExtern::default(),
                recorded_names: &NoRecordedDependencyNames,
            });
            assert_eq!(
                rust_unit_standard_root_certificate(&names),
                RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content {
                    name: root_name.into()
                }),
                "{root_name}: {names:?}"
            );
        }
    }

    #[test]
    fn registry_assumption_does_not_certify_without_a_lock() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nserde='1'\n";
        assert!(matches!(
            certificate(member, None, &[], &RustReachingRustflagsExtern::default()),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                RustUnitExternGap::AssumedRegistryLibraryName { .. }
            ))
        ));
    }

    #[test]
    fn unrenamed_git_without_a_manifest_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nserde={git='https://example.invalid/serde'}\n";
        match certificate(member, None, &[], &RustReachingRustflagsExtern::default()) {
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                RustUnitExternGap::UnreadableUnrenamedPathOrGit { key, .. },
            )) => assert_eq!(key, "serde"),
            other => panic!("expected provider gap, got {other:?}"),
        }
    }

    #[test]
    fn reaching_extern_core_is_content_and_unparseable_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n";
        let mut reaching = RustReachingRustflagsExtern::new();
        reaching.insert(
            PathBuf::from("root-a"),
            RustReachingRootRustflags {
                extern_names: ["core".to_owned()].into_iter().collect(),
                sysroot: false,
                unparseable: false,
            },
        );
        assert_eq!(
            certificate(member, None, &[], &reaching),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content {
                name: "core".into()
            })
        );
        let mut unparseable = RustReachingRustflagsExtern::new();
        unparseable.insert(
            PathBuf::from("root-a"),
            RustReachingRootRustflags {
                extern_names: BTreeSet::new(),
                sysroot: false,
                unparseable: true,
            },
        );
        assert!(matches!(
            certificate(member, None, &[], &unparseable),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                RustUnitExternGap::UnparseableExternFlag { .. }
            ))
        ));
    }

    #[test]
    fn sysroot_flag_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n";
        let mut reaching = RustReachingRustflagsExtern::new();
        reaching.insert(
            PathBuf::from("root-a"),
            RustReachingRootRustflags {
                extern_names: BTreeSet::new(),
                sysroot: true,
                unparseable: false,
            },
        );
        assert!(matches!(
            certificate(member, None, &[], &reaching),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                RustUnitExternGap::SysrootFlag { .. }
            ))
        ));
    }

    #[test]
    fn per_dependency_variants_are_typed_and_impostor_uses_the_manifest_name() {
        let inline = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "core",
            package_name: "plain",
            renamed: true,
            workspace_inherited: false,
            source_kind: CargoLockSourceKind::Path,
            manifest_library_name: None,
            manifest_library_explicit: false,
            recorded_library_name: None,
            resolved_extern_name: None,
        });
        assert_eq!(inline.name, "core");
        assert_eq!(
            inline.completeness,
            RustExternNameCompleteness::Known(RustExternNameSource::InlineRename)
        );
        let impostor = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "impostor",
            package_name: "impostor",
            renamed: false,
            workspace_inherited: false,
            source_kind: CargoLockSourceKind::CratesIo,
            manifest_library_name: Some("anyhow"),
            manifest_library_explicit: true,
            recorded_library_name: None,
            resolved_extern_name: None,
        });
        assert_eq!(impostor.name, "anyhow");
        assert_eq!(
            impostor.completeness,
            RustExternNameCompleteness::Known(RustExternNameSource::SelectedManifestLib)
        );
        let default_name = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "some-key",
            package_name: "some-key",
            renamed: false,
            workspace_inherited: false,
            source_kind: CargoLockSourceKind::Path,
            manifest_library_name: Some("some_key"),
            manifest_library_explicit: false,
            recorded_library_name: None,
            resolved_extern_name: None,
        });
        assert_eq!(
            default_name.completeness,
            RustExternNameCompleteness::Known(RustExternNameSource::SelectedManifestPackageName)
        );
        let recorded = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "recorded",
            package_name: "recorded",
            renamed: false,
            workspace_inherited: false,
            source_kind: CargoLockSourceKind::CratesIo,
            manifest_library_name: None,
            manifest_library_explicit: false,
            recorded_library_name: Some("from_store"),
            resolved_extern_name: None,
        });
        assert_eq!(recorded.name, "from_store");
        assert_eq!(
            recorded.completeness,
            RustExternNameCompleteness::Known(RustExternNameSource::Recorded)
        );
        let assumed = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "serde-json",
            package_name: "serde-json",
            renamed: false,
            workspace_inherited: false,
            source_kind: CargoLockSourceKind::CratesIo,
            manifest_library_name: None,
            manifest_library_explicit: false,
            recorded_library_name: None,
            resolved_extern_name: None,
        });
        assert_eq!(assumed.name, "serde_json");
        assert_eq!(
            assumed.completeness,
            RustExternNameCompleteness::Assumed(
                RustExternNameAssumption::RegistryManifestUnavailable
            )
        );
        let path_gap = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "helper",
            package_name: "helper",
            renamed: false,
            workspace_inherited: false,
            source_kind: CargoLockSourceKind::Path,
            manifest_library_name: None,
            manifest_library_explicit: false,
            recorded_library_name: None,
            resolved_extern_name: None,
        });
        assert!(matches!(
            path_gap.completeness,
            RustExternNameCompleteness::Unknown(
                RustUnitExternGap::UnreadableUnrenamedPathOrGit { .. }
            )
        ));
        let inherited = rust_dependency_extern_name(&RustDependencyExternInput {
            key: "core",
            package_name: "core",
            renamed: false,
            workspace_inherited: true,
            source_kind: CargoLockSourceKind::Path,
            manifest_library_name: None,
            manifest_library_explicit: false,
            recorded_library_name: None,
            resolved_extern_name: None,
        });
        assert!(matches!(
            inherited.completeness,
            RustExternNameCompleteness::Unknown(
                RustUnitExternGap::UnresolvedInheritedPathOrGit { .. }
            )
        ));
    }

    fn build_names(
        member: &str,
        extras: &[(&str, &str)],
        edges: &[RustCrateDependency],
        configuration: &RustCargoConfiguration,
        enabled: &BTreeSet<String>,
        features_complete: bool,
        lock: &BTreeMap<RustDependencyEdgeKey, RustLockPackage>,
    ) -> RustUnitExternNames {
        let manifests = [("app/Cargo.toml", member)]
            .into_iter()
            .chain(extras.iter().copied())
            .map(|(path, source)| (PathBuf::from(path), mount(path, source)))
            .collect::<BTreeMap<_, _>>();
        let package = &manifests[Path::new("app/Cargo.toml")];
        let associations = lock
            .iter()
            .map(|((key, kind, predicate), entry)| {
                use crate::cargo_lock_identity::{CargoLocalPatchEvidence, CargoLockedPackage};
                let association_key = CargoLockAssociationKey {
                    owner_manifest: package.relative_path.clone(),
                    owner_manifest_oid: package.content_oid,
                    dependency_key: key.clone(),
                    dependency_kind: *kind,
                    target_predicate: predicate.clone(),
                };
                let locked = CargoLockedPackage {
                    key: association_key.clone(),
                    lock_path: "Cargo.lock".into(),
                    lock_oid: git2::Oid::zero(),
                    dependency_reference: entry.name.clone(),
                    name: entry.name.clone(),
                    version: entry.version.clone(),
                    source_kind: entry.source_kind,
                    source: None,
                    checksum: entry.checksum.clone(),
                };
                (
                    association_key,
                    CargoLockAssociation::LocalPatch {
                        package: Box::new(locked),
                        evidence: CargoLocalPatchEvidence {
                            manifest: PathBuf::new(),
                            manifest_oid: git2::Oid::zero(),
                        },
                    },
                )
            })
            .collect();
        let roots = if manifests.contains_key(Path::new("Cargo.toml")) {
            vec![PathBuf::new()]
        } else {
            vec![PathBuf::from("app")]
        };
        rust_unit_effective_extern_names(&RustUnitExternInput {
            target_kind: RustCallerTargetKind::Library,
            package,
            manifests: &manifests,
            dependencies: edges,
            features: &BTreeSet::new(),
            enabled_dependencies: enabled,
            features_complete,
            lock_packages: &associations,
            build_roots: &roots,
            configuration,
            reaching_rustflags: &RustReachingRustflagsExtern::default(),
            recorded_names: &NoRecordedDependencyNames,
        })
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16694: inherited fallback names must retain inventory gaps"
    )]
    fn inherited_fallback_inventory_gap_is_not_certified() {
        let member =
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nwidget={workspace=true}\n";
        let workspace =
            "[workspace]\nmembers=['app']\n[workspace.dependencies]\nwidget={path='widget'}\n";
        let owners = ["", "app"]
            .into_iter()
            .map(|directory| {
                let path = PathBuf::from(directory);
                (
                    path.clone(),
                    crate::cargo_config::acquired::RustCargoConfigOwnerFacts {
                        workspace: path,
                        targets: Vec::new(),
                        target_configured: false,
                        target_defining: Vec::new(),
                        target_unsupported: false,
                        build_mode: crate::cargo_config::RustStdlibBuildMode::Prebuilt,
                        cfg_atoms: BTreeSet::new(),
                        host_cfg_atoms: BTreeSet::new(),
                        has_extern_flags: false,
                        source_effect: crate::cargo_config::RustCargoConfigSourceEffect::Preserves,
                        complete: true,
                        external_source_unresolved: false,
                        local_layers: Vec::new(),
                    },
                )
            })
            .collect();
        let view = crate::cargo_config::acquired::RustCargoAcquiredConfigView {
            owners,
            complete: true,
            ..Default::default()
        };
        let config = RustCargoConfiguration::from_acquired_view(&view, std::iter::empty());
        let mounts = vec![
            mount("Cargo.toml", workspace),
            mount("app/Cargo.toml", member),
        ];
        let targets = crate::selected_context::rust_crate_targets(
            [(PathBuf::from("app/src/lib.rs"), git2::Oid::zero())],
            mounts,
            &config,
        )
        .unwrap();
        let target = targets
            .iter()
            .find(|target| {
                target.manifest_path == Path::new("app/Cargo.toml")
                    && target.kind == RustCallerTargetKind::Library
            })
            .unwrap();
        assert!(
            target
                .dependencies
                .iter()
                .any(|edge| edge.key == "widget" && edge.extern_name_gap.is_some())
        );
        let names = build_names(
            member,
            &[("Cargo.toml", workspace)],
            &target.dependencies,
            &config,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            matches!(
                rust_unit_standard_root_certificate(&names),
                RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                    RustUnitExternGap::UnresolvedInheritedPathOrGit { .. }
                ))
            ),
            "{names:?}"
        );
        let normal = "[package]\nname='widget'\nversion='0.1.0'\n[lib]\nname='safe_widget'\n";
        let mounts = vec![
            mount("Cargo.toml", workspace),
            mount("app/Cargo.toml", member),
            mount("widget/Cargo.toml", normal),
        ];
        let targets = crate::selected_context::rust_crate_targets(
            [(PathBuf::from("app/src/lib.rs"), git2::Oid::zero())],
            mounts,
            &config,
        )
        .unwrap();
        let target = targets
            .iter()
            .find(|target| {
                target.manifest_path == Path::new("app/Cargo.toml")
                    && target.kind == RustCallerTargetKind::Library
            })
            .unwrap();
        let names = build_names(
            member,
            &[("Cargo.toml", workspace), ("widget/Cargo.toml", normal)],
            &target.dependencies,
            &config,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert_eq!(
            rust_unit_standard_root_certificate(&names),
            RustUnitCertificate::Certified,
            "{names:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16694: library unit tests include development dependencies"
    )]
    fn library_dev_dependencies_participate_in_certificate() {
        let config = RustCargoConfiguration::for_test_recorded(Path::new("app"));
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dev-dependencies]\nhelper={path='../helper'}\n";
        let core = "[package]\nname='helper'\nversion='0.1.0'\n[lib]\nname='core'\n";
        let normal = "[package]\nname='helper'\nversion='0.1.0'\n";
        let mut edge = dep("helper", "core", Some("helper/Cargo.toml"));
        edge.kind = RustCargoDependencyKind::Development;
        for (source, expected) in [(core, false), (normal, true)] {
            let names = build_names(
                member,
                &[("helper/Cargo.toml", source)],
                &[edge.clone()],
                &config,
                &BTreeSet::new(),
                true,
                &BTreeMap::new(),
            );
            assert_eq!(
                rust_unit_standard_root_certificate(&names) == RustUnitCertificate::Certified,
                expected,
                "{names:?}"
            );
        }
        let renamed = "[package]\nname='app'\nversion='0.1.0'\n[dev-dependencies]\ncore={package='helper',path='../helper'}\n";
        edge.key = "core".into();
        let names = build_names(
            renamed,
            &[("helper/Cargo.toml", normal)],
            &[edge],
            &config,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            matches!(
                rust_unit_standard_root_certificate(&names),
                RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Content { .. })
            ),
            "{names:?}"
        );
    }

    #[test]
    fn inherited_rename_uses_the_resolved_inventory_name() {
        let member =
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper={workspace=true}\n";
        let plain = "[package]\nname='plain'\nversion='0.1.0'\n[lib]\nname='core'\n";
        let edges = [RustCrateDependency {
            extern_name: "helper".into(),
            extern_name_gap: None,
            key: "helper".into(),
            kind: RustCargoDependencyKind::Normal,
            target_predicate: None,
            manifest_path: Some(PathBuf::from("plain/Cargo.toml")),
        }];
        let names = build_names(
            member,
            &[("plain/Cargo.toml", plain)],
            &edges,
            &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(names.names.contains("helper"), "{names:?}");
        assert!(!names.names.contains("core"), "{names:?}");
    }

    #[test]
    fn target_specific_edges_pair_with_their_own_path() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[target.'cfg(unix)'.dependencies]\nhelper={path='../one'}\n[target.'cfg(windows)'.dependencies]\nhelper={path='../two'}\n";
        let one = "[package]\nname='one'\nversion='0.1.0'\n";
        let two = "[package]\nname='two'\nversion='0.1.0'\n[lib]\nname='core'\n";
        let edges = [
            RustCrateDependency {
                extern_name: "one".into(),
                extern_name_gap: None,
                key: "helper".into(),
                kind: RustCargoDependencyKind::Normal,
                target_predicate: Some("cfg(unix)".into()),
                manifest_path: Some(PathBuf::from("one/Cargo.toml")),
            },
            RustCrateDependency {
                extern_name: "core".into(),
                extern_name_gap: None,
                key: "helper".into(),
                kind: RustCargoDependencyKind::Normal,
                target_predicate: Some("cfg(windows)".into()),
                manifest_path: Some(PathBuf::from("two/Cargo.toml")),
            },
        ];
        let names = build_names(
            member,
            &[("one/Cargo.toml", one), ("two/Cargo.toml", two)],
            &edges,
            &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(names.names.contains("core"), "{names:?}");
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16694: workspace patch can replace registry library name"
    )]
    #[test]
    fn root_manifest_patch_with_unreadable_replacement_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='1'\n";
        let root = "[workspace]\nmembers=['app']\n[patch.crates-io]\nhelper={path='missing'}\n";
        let names = build_names(
            member,
            &[("Cargo.toml", root)],
            &[],
            &RustCargoConfiguration::for_test_recorded(Path::new("")),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        let clean = build_names(
            member,
            &[("Cargo.toml", "[workspace]\nmembers=['app']\n")],
            &[],
            &RustCargoConfiguration::for_test_recorded(Path::new("")),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            !clean.missing.iter().any(|gap| matches!(
                gap,
                RustUnitExternGap::UnresolvedOverrideNamesDependency { .. }
            )),
            "{clean:?}"
        );
        assert!(
            names.missing.iter().any(|gap| matches!(
                gap,
                RustUnitExternGap::UnresolvedOverrideNamesDependency { .. }
            )),
            "{names:?}"
        );
    }

    #[test]
    fn discarded_manifest_patch_table_does_not_create_override_name_gap() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='1'\n";
        for effective_helper in [false, true] {
            let (discarded, effective) = if effective_helper {
                ("other", "helper")
            } else {
                ("helper", "other")
            };
            let root = format!(
                "[workspace]\nmembers=['app']\n[patch.crates-io]\n{discarded}={{path='missing'}}\n[patch.'https://github.com/rust-lang/crates.io-index']\n{effective}={{path='other'}}\n"
            );
            let names = build_names(
                member,
                &[("Cargo.toml", &root)],
                &[],
                &RustCargoConfiguration::for_test_recorded(Path::new("")),
                &BTreeSet::new(),
                true,
                &BTreeMap::new(),
            );
            assert_eq!(names.missing.iter().any(|gap| matches!(gap, RustUnitExternGap::UnresolvedOverrideNamesDependency { key } if key == "helper")), effective_helper, "{names:?}");
        }
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#17029: an inherited workspace path dependency read the raw member spec and reported a patch gap"
    )]
    #[test]
    fn inherited_dependency_patch_proof_reads_the_workspace_entry() {
        let member =
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nfoo={workspace=true}\n";
        let patch = "[patch.crates-io]\nfoo={path='patched'}\nreal-foo={path='patched'}\n";
        let foo = "[package]\nname='foo'\nversion='0.1.0'\n";
        let real_foo = "[package]\nname='real-foo'\nversion='0.1.0'\n[lib]\nname='foo'\n";
        let resolved = [dep("foo", "foo", Some("foo/Cargo.toml"))];
        let names_with = |workspace_dependencies: &str,
                          extras: &[(&str, &str)],
                          member: &str,
                          edges: &[RustCrateDependency]| {
            let root = format!("[workspace]\nmembers=['app']\n{workspace_dependencies}{patch}");
            let mut manifests = vec![("Cargo.toml", root.as_str())];
            manifests.extend_from_slice(extras);
            build_names(
                member,
                &manifests,
                edges,
                &RustCargoConfiguration::for_test_recorded(Path::new("")),
                &BTreeSet::new(),
                true,
                &BTreeMap::new(),
            )
        };
        let names = |workspace_dependencies: &str, extras: &[(&str, &str)], member: &str| {
            names_with(workspace_dependencies, extras, member, &resolved)
        };
        let override_gap = |names: &RustUnitExternNames| {
            names.missing.iter().any(|gap| {
                matches!(
                    gap,
                    RustUnitExternGap::UnresolvedOverrideNamesDependency { key } if key == "foo"
                )
            })
        };
        // An inherited path dependency is not patched, with or without an
        // explicit package on the workspace entry.
        for (entry, manifest) in [
            ("foo={path='foo'}", foo),
            ("foo={package='real-foo',path='foo'}", real_foo),
        ] {
            let names = names(
                &format!("[workspace.dependencies]\n{entry}\n"),
                &[("foo/Cargo.toml", manifest)],
                member,
            );
            assert!(names.names.contains("foo"), "{entry}: {names:?}");
            // The test configuration records only the workspace root, so the
            // member's own configuration is the one remaining gap.
            assert_eq!(
                names.missing,
                vec![RustUnitExternGap::ConfigurationUnavailable {
                    directory: PathBuf::from("app")
                }],
                "{entry}: {names:?}"
            );
        }
        // A member-level `package` beside `workspace = true` is ignored by
        // Cargo, so it neither renames nor hides the inherited registry source.
        for member in [
            member,
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nfoo={workspace=true,package='foo'}\n",
        ] {
            // An inherited registry dependency stays patchable by name.
            let registry = names("[workspace.dependencies]\nfoo='1.0'\n", &[], member);
            assert!(override_gap(&registry), "{member}: {registry:?}");
            // A missing workspace entry proves no path source.
            let missing = names("", &[], member);
            assert!(override_gap(&missing), "{member}: {missing:?}");
        }
        // Without the inventory's resolved edge an inherited rename or path
        // proves nothing, including entries Cargo rejects but whose keys are
        // well typed.
        for entry in [
            "foo={path='foo'}",
            "foo={package='real-foo',path='foo'}",
            "foo={package='real-foo'}",
            "foo={package='real-foo',path='foo',git='https://example.com/foo'}",
        ] {
            let names = names_with(
                &format!("[workspace.dependencies]\n{entry}\n"),
                &[],
                member,
                &[],
            );
            assert!(override_gap(&names), "{entry}: {names:?}");
            assert!(
                names.missing.iter().any(|gap| matches!(
                    gap,
                    RustUnitExternGap::UnresolvedInheritedPathOrGit { key } if key == "foo"
                )),
                "{entry}: {names:?}"
            );
        }
        // Without an observable workspace manifest the inheritance stays
        // unresolved, and the member's own patch keeps the gap.
        let standalone = build_names(
            &format!("{member}{patch}"),
            &[],
            &[],
            &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(override_gap(&standalone), "{standalone:?}");
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16694: an assumed registry library name certified the unit"
    )]
    #[test]
    fn assumed_registry_library_name_is_a_provider_gap() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='1'\n";
        let configuration = RustCargoConfiguration::for_test_recorded(Path::new("app"));
        let assumed = build_names(
            member,
            &[],
            &[dep("helper", "helper", None)],
            &configuration,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            assumed.missing.iter().any(|gap| matches!(
                gap,
                RustUnitExternGap::AssumedRegistryLibraryName { key, package }
                    if key == "helper" && package == "helper"
            )),
            "{assumed:?}"
        );
        assert_eq!(
            rust_unit_standard_root_certificate(&assumed),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                RustUnitExternGap::AssumedRegistryLibraryName {
                    key: "helper".into(),
                    package: "helper".into(),
                }
            ))
        );

        let known_manifest =
            "[package]\nname='helper'\nversion='1.0.0'\n[lib]\nname='helper_api'\n";
        let known = build_names(
            member,
            &[("helper/Cargo.toml", known_manifest)],
            &[dep("helper", "helper_api", Some("helper/Cargo.toml"))],
            &configuration,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert_eq!(
            rust_unit_standard_root_certificate(&known),
            RustUnitCertificate::Certified,
            "{known:?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16694: paths override can replace registry library name"
    )]
    #[test]
    fn config_paths_override_with_unreadable_replacement_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='1'\n";
        let source = b"paths = ['/missing']\n";
        let configuration = recorded_config_with_local_document(
            Path::new("app"),
            Path::new("app/.cargo/config.toml"),
            source,
        );
        assert!(
            configuration
                .standard_root_gaps(Path::new("app"))
                .unwrap()
                .contains(&crate::cargo_config::RustStandardRootConfigGap::PathsOverride)
        );
        let names = build_names(
            member,
            &[],
            &[],
            &configuration,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            names.missing.iter().any(|gap| matches!(
                gap,
                RustUnitExternGap::UnresolvedOverrideNamesDependency { .. }
            )),
            "{names:?}"
        );
    }

    #[test]
    fn optional_sysroot_lib_follows_inventory_activation() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper={path='../helper',optional=true}\n";
        let helper = "[package]\nname='helper'\nversion='0.1.0'\n[lib]\nname='core'\n";
        let config = RustCargoConfiguration::for_test_recorded(Path::new("app"));
        let edges = [RustCrateDependency {
            extern_name: "core".into(),
            extern_name_gap: None,
            key: "helper".into(),
            kind: RustCargoDependencyKind::Normal,
            target_predicate: None,
            manifest_path: Some(PathBuf::from("helper/Cargo.toml")),
        }];
        let enabled = build_names(
            member,
            &[("helper/Cargo.toml", helper)],
            &edges,
            &config,
            &["helper".to_owned()].into_iter().collect(),
            true,
            &BTreeMap::new(),
        );
        assert!(enabled.names.contains("core"), "{enabled:?}");
        let inactive = build_names(
            member,
            &[("helper/Cargo.toml", helper)],
            &edges,
            &config,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(!inactive.names.contains("core"), "{inactive:?}");
        let unknown = build_names(
            member,
            &[("helper/Cargo.toml", helper)],
            &edges,
            &config,
            &BTreeSet::new(),
            false,
            &BTreeMap::new(),
        );
        assert!(
            unknown
                .missing
                .iter()
                .any(|gap| matches!(gap, RustUnitExternGap::FeaturesIncompleteForSysroot { .. })),
            "{unknown:?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16694: strong dependency feature must activate optional sysroot library"
    )]
    #[test]
    fn strong_feature_inventory_cannot_certify_sysroot_library() {
        assert_inventory_feature_blocks_certificate("helper/some_feature");
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16694: dep feature suppresses implicit feature but activates dependency"
    )]
    #[test]
    fn dep_feature_inventory_cannot_certify_sysroot_library() {
        assert_inventory_feature_blocks_certificate("dep:helper");
    }

    fn assert_inventory_feature_blocks_certificate(feature: &str) {
        let member = format!(
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper={{path='../helper',optional=true}}\n[features]\nactivate=['{feature}']\n"
        );
        let helper = "[package]\nname='helper'\nversion='0.1.0'\n[lib]\nname='core'\n[features]\nsome_feature=[]\n";
        let mounts = vec![
            mount("app/Cargo.toml", &member),
            mount("helper/Cargo.toml", helper),
        ];
        let configuration = RustCargoConfiguration::for_test_recorded(Path::new("app"));
        let inventory = crate::selected_context::rust_target_configuration(
            Path::new("app/Cargo.toml"),
            RustCallerTargetKind::Library,
            mounts,
            &configuration,
        )
        .unwrap();
        assert!(
            inventory.enabled_dependencies.contains("helper"),
            "{inventory:?}"
        );
        let edges = [dep("helper", "core", Some("helper/Cargo.toml"))];
        let names = build_names(
            &member,
            &[("helper/Cargo.toml", helper)],
            &edges,
            &configuration,
            &inventory.enabled_dependencies,
            true,
            &BTreeMap::new(),
        );
        assert!(
            matches!(
                rust_unit_standard_root_certificate(&names),
                RustUnitCertificate::Uncertified(_)
            ),
            "{names:?}"
        );
    }

    #[test]
    fn optional_reserved_key_follows_activation() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\ncore={package='plain',path='../plain',optional=true}\n";
        let plain = "[package]\nname='plain'\nversion='0.1.0'\n";
        let configuration = RustCargoConfiguration::for_test_recorded(Path::new("app"));
        let inactive = build_names(
            member,
            &[("plain/Cargo.toml", plain)],
            &[],
            &configuration,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(!inactive.names.contains("core"), "{inactive:?}");
        assert!(
            inactive.inactive_optional.contains(&"core".to_owned()),
            "{inactive:?}"
        );
        let enabled = build_names(
            member,
            &[("plain/Cargo.toml", plain)],
            &[],
            &configuration,
            &["core".to_owned()].into_iter().collect(),
            true,
            &BTreeMap::new(),
        );
        assert!(enabled.names.contains("core"), "{enabled:?}");
        let unknown = build_names(
            member,
            &[("plain/Cargo.toml", plain)],
            &[],
            &configuration,
            &BTreeSet::new(),
            false,
            &BTreeMap::new(),
        );
        assert!(
            unknown
                .missing
                .iter()
                .any(|gap| matches!(gap, RustUnitExternGap::FeaturesIncompleteForSysroot { .. })),
            "{unknown:?}"
        );
    }

    #[test]
    fn acquisition_failure_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n";
        let names = build_names(
            member,
            &[],
            &[],
            &RustCargoConfiguration::default(),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            names
                .missing
                .iter()
                .any(|gap| matches!(gap, RustUnitExternGap::ConfigurationUnavailable { .. })),
            "{names:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#16694: a recorded configuration gap certified the unit")]
    fn recorded_rustc_wrapper_configuration_gap_is_provider() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n";
        let configuration = recorded_config_with_local_document(
            Path::new("app"),
            Path::new("app/.cargo/config.toml"),
            b"[build]\nrustc-wrapper = 'wrapper'\n",
        );
        let names = build_names(
            member,
            &[],
            &[],
            &configuration,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        let config_gap = crate::cargo_config::RustStandardRootConfigGap::RustcWrapper;
        assert!(
            configuration
                .standard_root_gaps(Path::new("app"))
                .unwrap()
                .contains(&config_gap)
        );
        assert_eq!(
            rust_unit_standard_root_certificate(&names),
            RustUnitCertificate::Uncertified(RustUnitUncertifiedCause::Provider(
                RustUnitExternGap::ConfigurationGap {
                    directory: PathBuf::from("app"),
                    gap: config_gap,
                }
            )),
            "{names:?}"
        );

        let clean = build_names(
            member,
            &[],
            &[],
            &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert_eq!(
            rust_unit_standard_root_certificate(&clean),
            RustUnitCertificate::Certified,
            "{clean:?}"
        );
    }

    #[test]
    fn exact_lock_identity_controls_source_kind() {
        let member = "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='2'\n";
        let config = RustCargoConfiguration::for_test_recorded(Path::new("app"));
        let no_lock = build_names(
            member,
            &[],
            &[],
            &config,
            &BTreeSet::new(),
            true,
            &BTreeMap::new(),
        );
        assert!(
            !no_lock
                .missing
                .iter()
                .any(|gap| matches!(gap, RustUnitExternGap::UnreadableUnrenamedPathOrGit { .. })),
            "{no_lock:?}"
        );
        let mut lock = BTreeMap::new();
        lock.insert(
            ("helper".to_owned(), RustCargoDependencyKind::Normal, None),
            RustLockPackage {
                name: "helper".into(),
                version: "2.0.0".into(),
                source_kind: CargoLockSourceKind::Git,
                checksum: CargoLockChecksum::Missing,
            },
        );
        // Synthetic association: the production association type currently
        // represents local patch evidence only, not ordinary Git lock edges.
        let git = build_names(member, &[], &[], &config, &BTreeSet::new(), true, &lock);
        assert!(
            git.missing
                .iter()
                .any(|gap| matches!(gap, RustUnitExternGap::UnreadableUnrenamedPathOrGit { .. })),
            "{git:?}"
        );
    }

    #[brokk_bifrost_test_macros::hardwon("#16694: ambiguous lock edge must not pick a package")]
    #[test]
    fn ambiguous_lock_association_prevents_certification() {
        let member = mount(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nhelper='2'\n",
        );
        let key = CargoLockAssociationKey {
            owner_manifest: member.relative_path.clone(),
            owner_manifest_oid: member.content_oid,
            dependency_key: "helper".into(),
            dependency_kind: RustCargoDependencyKind::Normal,
            target_predicate: None,
        };
        let associations = [(key, CargoLockAssociation::AmbiguousEdge)]
            .into_iter()
            .collect();
        let manifests = [(member.relative_path.clone(), member.clone())]
            .into_iter()
            .collect();
        let names = rust_unit_effective_extern_names(&RustUnitExternInput {
            target_kind: RustCallerTargetKind::Library,
            package: &member,
            manifests: &manifests,
            dependencies: &[],
            features: &BTreeSet::new(),
            enabled_dependencies: &BTreeSet::new(),
            features_complete: true,
            lock_packages: &associations,
            build_roots: &[PathBuf::from("app")],
            configuration: &RustCargoConfiguration::for_test_recorded(Path::new("app")),
            reaching_rustflags: &RustReachingRustflagsExtern::default(),
            recorded_names: &NoRecordedDependencyNames,
        });
        assert!(
            names
                .missing
                .contains(&RustUnitExternGap::AmbiguousLockAssociation {
                    key: "helper".into()
                }),
            "{names:?}"
        );
        assert!(matches!(
            rust_unit_standard_root_certificate(&names),
            RustUnitCertificate::Uncertified(_)
        ));
    }

    #[test]
    fn certificate_entry_points_have_no_production_callers() {
        fn visit(directory: &Path, out: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    visit(&path, out);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    out.push(path);
                }
            }
        }
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        visit(&source, &mut files);
        for file in files {
            if file
                .file_name()
                .is_some_and(|name| name == "unit_externs.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            assert!(
                !text.contains("rust_dependency_extern_name("),
                "production consumer appeared in {file:?}"
            );
            assert!(
                !text.contains("rust_unit_standard_root_certificate("),
                "production consumer appeared in {file:?}"
            );
        }
    }

    #[test]
    fn renamed_fact_is_additive_to_the_existing_dependency_fact_surface() {
        let renamed = mount(
            "app/Cargo.toml",
            "[package]\nname='app'\nversion='0.1.0'\n[dependencies]\nplain={package='other',path='../plain'}\n",
        );
        let fact = &renamed.facts.dependencies[0];
        assert!(fact.renamed);
        assert_eq!(fact.manifest_name, "plain");
        assert_eq!(fact.exposed_name, "plain");
        assert_eq!(fact.package_name.as_deref(), Some("other"));
        assert_eq!(fact.relative_path.as_deref(), Some(Path::new("../plain")));
    }
}
