//! Immutable Rust mount context for native-resolution operations.
//!
//! Cargo and source bytes are consumed before operation construction. The
//! builder below accepts content-addressed facts backed by private exact
//! manifest bytes plus an exact selected path inventory, so module and include
//! reachability cannot consult the live filesystem. Dirty manifests use the
//! same input shape with an OID computed from their transient bytes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};

use brokk_bifrost_core::analyzer::resolution_facts::{
    FileResolutionFacts, ResolutionNamespace, ResolutionRootImportAnchor, ResolutionScopeId,
    ResolutionSiteId,
};
use brokk_bifrost_core::analyzer::rust_facts::{
    RustCfgCondition, RustIncludeHostBindingFact, RustModuleRouteFacts, RustUsageFacts,
    RustVisibility,
};
use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;
use brokk_bifrost_core::hash::HashMap as CargoHashMap;
use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
use git2::Oid;

use crate::cargo_config::RustCargoConfiguration;
use crate::cargo_manifest::RustCargoManifestDocument;
use crate::cargo_routes::{
    AUTO_TARGET_MAX_DEPTH, CargoBuildScriptPathState, RustCargoTargetKind, auto_cargo_target_kind,
    cargo_auto_target_enabled, cargo_build_script_path_state, cargo_dependency_table_kinds,
    cargo_dependency_value, cargo_library_autodiscovery_enabled,
    cargo_manifest_has_explicit_target, cargo_workspace_manifest_directory,
    inferred_cargo_target_name, inferred_cargo_target_paths, normalize_crate_name,
};

mod broad_discovery;
mod crate_inventory;
mod target_discovery;
pub use broad_discovery::{
    ManifestPartialScope, rust_broad_target_discovery_completeness,
    rust_broad_target_discovery_completeness_with_workspace_failures,
    rust_broad_target_discovery_completeness_with_workspace_failures_and_check,
    rust_directory_omission_affects_cargo, rust_listing_failures_affect_cargo,
    rust_manifest_partial_scope,
};
pub use crate_inventory::{
    DevDependencyCycleEdgeDropped, ReachingClosureFailure, RustCrateDependency, RustCrateTarget,
    RustExternNameGap, RustExternNameGapReason, RustFeatureActivation,
    RustSelectedWorkspaceFailures, RustTargetConfiguration, RustTargetConfigurationWorkspace,
    merge_rust_configuration_atoms, rust_crate_targets, rust_crate_targets_with_workspace_failures,
    rust_crate_targets_with_workspace_failures_and_check, rust_target_configuration,
    rust_target_configuration_directory,
};
#[cfg(any(test, feature = "test-support"))]
pub use crate_inventory::{
    rust_crate_targets_with_legacy_dependencies,
    rust_crate_targets_with_legacy_dependencies_and_check,
    rust_target_configuration_before_preparation,
};
pub use target_discovery::cargo_manifest_documents;

pub fn cargo_dependency_tables_with_kind(
    manifest: &RustCargoManifestDocument,
) -> Vec<(
    crate::cargo_routes::RustCargoDependencyKind,
    Option<&str>,
    &toml::map::Map<String, toml::Value>,
)> {
    let mut tables = Vec::new();
    for (table_name, kind) in cargo_dependency_table_kinds(
        crate::cargo_routes::RustCargoDependencyKind::Normal,
        crate::cargo_routes::RustCargoDependencyKind::Development,
        crate::cargo_routes::RustCargoDependencyKind::Build,
    ) {
        if let Some(table) = manifest.get(table_name).and_then(toml::Value::as_table) {
            tables.push((kind, None, table));
        }
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for (predicate, target) in targets {
            let Some(target) = target.as_table() else {
                continue;
            };
            for (table_name, kind) in cargo_dependency_table_kinds(
                crate::cargo_routes::RustCargoDependencyKind::Normal,
                crate::cargo_routes::RustCargoDependencyKind::Development,
                crate::cargo_routes::RustCargoDependencyKind::Build,
            ) {
                if let Some(table) = target.get(table_name).and_then(toml::Value::as_table) {
                    tables.push((kind, Some(predicate.as_str()), table));
                }
            }
        }
    }
    tables
}

/// Validate one dependency declaration the way Cargo's manifest schema does
/// for the keys Bifrost reads. Member tables are checked when a manifest is
/// mounted; an inherited `[workspace.dependencies]` entry is checked where it
/// is consumed.
pub(crate) fn validate_dependency_entry(name: &str, value: &toml::Value) -> Result<(), String> {
    if !value.is_str() && !value.is_table() {
        return Err(format!("unsupported dependency entry {name}: {value:?}"));
    }
    if let Some(table) = value.as_table() {
        for key in [
            "workspace",
            "optional",
            "default-features",
            "default_features",
        ] {
            if table.get(key).is_some_and(|value| !value.is_bool()) {
                return Err(format!("dependency {name} has invalid {key}: {value:?}"));
            }
        }
        if table.get("features").is_some_and(|features| {
            features
                .as_array()
                .is_none_or(|features| features.iter().any(|feature| !feature.is_str()))
        }) {
            return Err(format!("dependency {name} has invalid features: {value:?}"));
        }
        for key in [
            "path", "package", "version", "git", "registry", "branch", "tag", "rev",
        ] {
            if table.get(key).is_some_and(|value| !value.is_str()) {
                return Err(format!("dependency {name} has invalid {key}: {value:?}"));
            }
        }
    }
    Ok(())
}

fn validate_dependency_tables(manifest: &RustCargoManifestDocument) -> Result<(), String> {
    let mut tables = Vec::new();
    for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = manifest.get(name) {
            tables.push((name, table));
        }
    }
    if let Some(targets) = manifest.get("target") {
        let targets = targets.as_table().ok_or("Cargo target must be a table")?;
        for target in targets.values() {
            let target = target
                .as_table()
                .ok_or("Cargo target predicate must contain a table")?;
            for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = target.get(name) {
                    tables.push((name, table));
                }
            }
        }
    }
    for (name, table) in tables {
        let table = table
            .as_table()
            .ok_or_else(|| format!("{name} must be a table"))?;
        for (name, value) in table {
            validate_dependency_entry(name, value)?;
        }
    }
    Ok(())
}

// Version 8 keeps each explicit Cargo target's exact declared name.
pub const RUST_CARGO_MANIFEST_FACT_VERSION: u16 = 8;

/// One cooperatively bounded unit while compiling selected Rust topology.
///
/// The language crate names the kind of work without owning a consumer budget.
/// Callers map these events onto the operation-local budget and cancellation
/// session that owns the complete request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustSelectedContextWork {
    ScopeNode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RustSelectedBuildOutcome<T> {
    Ready(T),
    Stopped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCargoManifestFacts {
    pub version: u16,
    pub is_workspace: bool,
    pub workspace_members: Box<[PathBuf]>,
    /// Literal workspace-relative directories this workspace never claims,
    /// including their descendants. Cargo does not expand exclude globs.
    pub workspace_excludes: Box<[PathBuf]>,
    pub workspace_package_edition: Option<RustCargoEdition>,
    pub package: Option<RustCargoPackageFact>,
    pub dependencies: Box<[RustCargoDependencyFact]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCargoPackageFact {
    pub package_name: String,
    pub library_name: String,
    pub library_path: PathBuf,
    pub automatic_targets: RustCargoAutomaticTargetFacts,
    pub explicit_targets: Box<[RustCargoTargetFact]>,
    pub build_script: Option<PathBuf>,
    /// Target settings this manifest declares in a form target discovery
    /// cannot read, such as a non-boolean `autobins`. Each one leaves the
    /// target inventory incomplete and names why.
    pub target_configuration_gaps: Box<[String]>,
    pub edition: RustCargoPackageEdition,
    pub workspace_path: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCargoAutomaticTargetFacts {
    pub library_explicit: bool,
    pub library: Option<bool>,
    pub binaries: Option<bool>,
    pub examples: Option<bool>,
    pub tests: Option<bool>,
    pub benches: Option<bool>,
    pub has_explicit_target: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCargoTargetFact {
    pub kind: RustCallerTargetKind,
    /// Cargo's exact target name: the declared `name` for an explicit target,
    /// never normalized. Cargo requires exact-name uniqueness per kind.
    pub name: String,
    pub candidate_paths: Box<[PathBuf]>,
    pub test_profile_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustCargoEdition {
    Rust2015,
    Rust2018,
    Rust2021,
    Rust2024,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustCargoPackageEdition {
    Explicit(RustCargoEdition),
    Workspace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCargoDependencyFact {
    pub manifest_name: String,
    pub exposed_name: String,
    /// `[dependencies.key] package = "..."` is present, so the KEY is the
    /// effective extern name. `package_name` alone is always Some for a
    /// resolved dependency and cannot distinguish a rename.
    pub renamed: bool,
    pub package_name: Option<String>,
    pub workspace_inherited: bool,
    pub target_predicate: Option<String>,
    pub relative_path: Option<PathBuf>,
    pub kind: RustCargoDependencyKind,
}

impl RustCargoDependencyFact {
    /// The manifest value this fact was derived from, including a
    /// `[target.'<predicate>'.<kind>]` table for a target-specific dependency.
    pub fn source_value<'a>(&self, manifest: &'a RustCargoManifestDocument) -> &'a toml::Value {
        let table = match self.kind {
            RustCargoDependencyKind::Normal => "dependencies",
            RustCargoDependencyKind::Development => "dev-dependencies",
            RustCargoDependencyKind::Build => "build-dependencies",
        };
        let scope = match &self.target_predicate {
            Some(predicate) => manifest
                .get("target")
                .and_then(|targets| targets.get(predicate)),
            None => None,
        };
        let table = match scope {
            Some(scope) => scope.get(table),
            None => manifest.get(table),
        };
        table
            .and_then(|table| table.get(&self.manifest_name))
            .expect("Cargo dependency fact retains its source table")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RustCargoDependencyKind {
    Normal,
    Development,
    Build,
}

impl RustCargoManifestFacts {
    /// Derive operation-local facts from one already parsed Cargo document.
    pub(crate) fn from_document(manifest: &RustCargoManifestDocument) -> Result<Self, String> {
        let is_workspace = manifest.get("workspace").is_some();
        let workspace_members = manifest
            .get("workspace")
            .and_then(|workspace| workspace.get("members"))
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .map(PathBuf::from)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let workspace_excludes = manifest
            .get("workspace")
            .and_then(|workspace| workspace.get("exclude"))
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
            .map(PathBuf::from)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let workspace_package_edition = match manifest
            .get("workspace")
            .and_then(|workspace| workspace.get("package"))
            .and_then(|package| package.get("edition"))
        {
            None => None,
            Some(toml::Value::String(edition)) => Some(parse_cargo_edition(edition)?),
            Some(_) => return Err("invalid Cargo workspace package edition fact".to_string()),
        };
        let package = if let Some(package_name) = manifest.package_name() {
            let package = manifest
                .get("package")
                .expect("a Cargo package name requires a package table");
            let fact = (|| -> Result<RustCargoPackageFact, String> {
                let library = manifest.get("lib");
                let has_explicit_target = cargo_manifest_has_explicit_target(manifest);
                let mut target_configuration_gaps = Vec::new();
                let automatic_targets = RustCargoAutomaticTargetFacts {
                    library_explicit: library.is_some(),
                    library: cargo_package_boolean(
                        package,
                        "autolib",
                        &mut target_configuration_gaps,
                    ),
                    binaries: cargo_package_boolean(
                        package,
                        "autobins",
                        &mut target_configuration_gaps,
                    ),
                    examples: cargo_package_boolean(
                        package,
                        "autoexamples",
                        &mut target_configuration_gaps,
                    ),
                    tests: cargo_package_boolean(
                        package,
                        "autotests",
                        &mut target_configuration_gaps,
                    ),
                    benches: cargo_package_boolean(
                        package,
                        "autobenches",
                        &mut target_configuration_gaps,
                    ),
                    has_explicit_target,
                };
                let library_name = manifest
                    .library_name()
                    .map(normalize_crate_name)
                    .unwrap_or_else(|| normalize_crate_name(package_name));
                let library_path = manifest
                    .library_path()
                    .unwrap_or_else(|error| {
                        target_configuration_gaps.push(error.to_string());
                        Path::new("src/lib.rs")
                    })
                    .to_path_buf();
                let edition = match package.get("edition") {
                    None => Ok(RustCargoPackageEdition::Explicit(
                        RustCargoEdition::Rust2015,
                    )),
                    Some(toml::Value::String(edition)) => {
                        parse_cargo_edition(edition).map(RustCargoPackageEdition::Explicit)
                    }
                    Some(toml::Value::Table(edition))
                        if edition.get("workspace").and_then(toml::Value::as_bool)
                            == Some(true) =>
                    {
                        Ok(RustCargoPackageEdition::Workspace)
                    }
                    Some(_) => Err("invalid Cargo package edition fact".to_string()),
                }?;
                if library.is_some_and(|library| library.as_table().is_none()) {
                    target_configuration_gaps.push("lib is not a table".to_string());
                }
                let explicit_targets = cargo_explicit_target_facts(
                    manifest,
                    package_name,
                    &mut target_configuration_gaps,
                );
                let build_script = cargo_build_script_fact(package, &mut target_configuration_gaps);
                Ok(RustCargoPackageFact {
                    package_name: package_name.to_string(),
                    library_name,
                    library_path,
                    automatic_targets,
                    explicit_targets: explicit_targets.into_boxed_slice(),
                    build_script,
                    target_configuration_gaps: target_configuration_gaps.into_boxed_slice(),
                    edition,
                    workspace_path: package
                        .get("workspace")
                        .and_then(toml::Value::as_str)
                        .map(PathBuf::from),
                })
            })()?;
            Some(fact)
        } else {
            None
        };
        let mut dependencies = Vec::new();
        validate_dependency_tables(manifest)?;
        for (kind, predicate, table) in cargo_dependency_tables_with_kind(manifest) {
            let kind = match kind {
                crate::cargo_routes::RustCargoDependencyKind::Normal => {
                    RustCargoDependencyKind::Normal
                }
                crate::cargo_routes::RustCargoDependencyKind::Development => {
                    RustCargoDependencyKind::Development
                }
                crate::cargo_routes::RustCargoDependencyKind::Build => {
                    RustCargoDependencyKind::Build
                }
            };
            for (exposed_name, value) in table {
                let workspace_inherited = value
                    .as_table()
                    .and_then(|table| table.get("workspace"))
                    .and_then(toml::Value::as_bool)
                    == Some(true);
                let package_rename = value
                    .as_table()
                    .and_then(|dependency| dependency.get("package"))
                    .and_then(toml::Value::as_str);
                let renamed = package_rename.is_some();
                let package_name = package_rename.unwrap_or(exposed_name);
                let relative_path = value
                    .as_table()
                    .and_then(|dependency| dependency.get("path"))
                    .and_then(toml::Value::as_str)
                    .map(PathBuf::from);
                dependencies.push(RustCargoDependencyFact {
                    target_predicate: predicate.map(str::to_string),
                    manifest_name: exposed_name.clone(),
                    renamed,
                    exposed_name: normalize_crate_name(exposed_name),
                    package_name: (!workspace_inherited).then(|| package_name.to_string()),
                    workspace_inherited,
                    relative_path,
                    kind,
                });
            }
        }
        dependencies.sort_by(|left, right| {
            left.exposed_name
                .cmp(&right.exposed_name)
                .then_with(|| left.kind.cmp(&right.kind))
        });
        Ok(Self {
            version: RUST_CARGO_MANIFEST_FACT_VERSION,
            is_workspace,
            workspace_members,
            workspace_excludes,
            workspace_package_edition,
            package,
            dependencies: dependencies.into_boxed_slice(),
        })
    }
}

fn cargo_package_boolean(
    package: &toml::Value,
    key: &str,
    target_configuration_gaps: &mut Vec<String>,
) -> Option<bool> {
    match package.get(key) {
        Some(toml::Value::Boolean(value)) => Some(*value),
        Some(_) => {
            target_configuration_gaps.push(format!("package.{key} is not a boolean"));
            None
        }
        None => None,
    }
}

fn cargo_explicit_target_facts(
    manifest: &RustCargoManifestDocument,
    package_name: &str,
    target_configuration_gaps: &mut Vec<String>,
) -> Vec<RustCargoTargetFact> {
    let mut facts = Vec::new();
    for (table_name, kind, cargo_kind) in [
        (
            "bin",
            RustCallerTargetKind::Binary,
            RustCargoTargetKind::Binary,
        ),
        (
            "example",
            RustCallerTargetKind::Example,
            RustCargoTargetKind::Example,
        ),
        (
            "test",
            RustCallerTargetKind::Test,
            RustCargoTargetKind::Test,
        ),
        (
            "bench",
            RustCallerTargetKind::Bench,
            RustCargoTargetKind::Bench,
        ),
    ] {
        let Some(value) = manifest.get(table_name) else {
            continue;
        };
        let Some(targets) = value.as_array() else {
            target_configuration_gaps.push(format!("{table_name} is not an array of tables"));
            continue;
        };
        for (index, target) in targets.iter().enumerate() {
            let Some(target) = target.as_table() else {
                target_configuration_gaps.push(format!("{table_name}[{index}] is not a table"));
                continue;
            };
            // Cargo requires `name` on every explicit target, whatever its
            // path. Retaining one without a name would invent an identity.
            let name = match target.get("name") {
                Some(toml::Value::String(name)) => Some(name.clone()),
                Some(_) => {
                    target_configuration_gaps
                        .push(format!("{table_name}[{index}].name is not a string"));
                    None
                }
                None => {
                    target_configuration_gaps.push(format!(
                        "{table_name}[{index}] has no name; Cargo rejects this target"
                    ));
                    None
                }
            };
            let candidate_paths = match target.get("path") {
                Some(toml::Value::String(path)) => vec![PathBuf::from(path)],
                Some(_) => {
                    target_configuration_gaps
                        .push(format!("{table_name}[{index}].path is not a string"));
                    Vec::new()
                }
                None => match &name {
                    Some(name) => {
                        let inferred = inferred_cargo_target_paths(cargo_kind, name, package_name);
                        if inferred.is_empty() {
                            target_configuration_gaps.push(format!(
                                "{table_name}[{index}] has no path Cargo can infer from its name"
                            ));
                        }
                        inferred
                    }
                    None => Vec::new(),
                },
            };
            let Some(name) = name else {
                continue;
            };
            if candidate_paths.is_empty() {
                continue;
            }
            let test_profile_enabled = if kind == RustCallerTargetKind::Binary {
                match target.get("test") {
                    Some(toml::Value::Boolean(enabled)) => *enabled,
                    Some(_) => {
                        target_configuration_gaps
                            .push(format!("{table_name}[{index}].test is not a boolean"));
                        true
                    }
                    None => true,
                }
            } else {
                true
            };
            facts.push(RustCargoTargetFact {
                kind,
                name,
                candidate_paths: candidate_paths.into_boxed_slice(),
                test_profile_enabled,
            });
        }
    }
    facts
}

/// Cargo's lexical target-path identity: `.` components are dropped and `..`
/// is retained. Joined under one package directory, two spellings match only
/// when Cargo's inferred-target suppression sees the same path.
///
/// This deliberately does not use the resolved candidate root: Cargo compares
/// the declared spelling with `..` unresolved, so `../<package>/src/bin/foo.rs`
/// and `src/bin/foo.rs` stay two targets even though both resolve to one file,
/// while a `./` spelling suppresses the inferred target.
fn lexical_cargo_target_path(path: &Path) -> PathBuf {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .collect()
}

/// Explicit target identities that can suppress an inferred target: exact
/// names and lexically spelled candidate paths, grouped by target kind. Built
/// once per package so each inferred root costs two membership lookups instead
/// of a scan over every explicit target.
pub(super) struct ExplicitTargetIdentities {
    names: BTreeMap<RustCallerTargetKind, BTreeSet<String>>,
    lexical_paths: BTreeMap<RustCallerTargetKind, BTreeSet<PathBuf>>,
}

impl ExplicitTargetIdentities {
    pub(super) fn new(package: &RustCargoPackageFact) -> Self {
        let mut names = BTreeMap::<RustCallerTargetKind, BTreeSet<String>>::new();
        let mut lexical_paths = BTreeMap::<RustCallerTargetKind, BTreeSet<PathBuf>>::new();
        for target in &package.explicit_targets {
            names
                .entry(target.kind)
                .or_default()
                .insert(target.name.clone());
            for candidate in &target.candidate_paths {
                lexical_paths
                    .entry(target.kind)
                    .or_default()
                    .insert(lexical_cargo_target_path(candidate));
            }
        }
        Self {
            names,
            lexical_paths,
        }
    }

    /// Whether an explicit target of `kind` has this exact name or this
    /// lexically spelled candidate path, either of which makes Cargo drop an
    /// inferred target.
    fn suppresses(
        &self,
        kind: RustCallerTargetKind,
        inferred_name: &str,
        inferred_root: &Path,
    ) -> bool {
        self.names
            .get(&kind)
            .is_some_and(|names| names.contains(inferred_name))
            || self
                .lexical_paths
                .get(&kind)
                .is_some_and(|paths| paths.contains(inferred_root))
    }
}

/// The selected target kind behind one auto-discovered Cargo target kind.
fn automatic_caller_target_kind(kind: RustCargoTargetKind) -> RustCallerTargetKind {
    match kind {
        RustCargoTargetKind::Library => {
            unreachable!("Cargo's automatic non-library target classifier cannot return a library")
        }
        RustCargoTargetKind::Binary => RustCallerTargetKind::Binary,
        RustCargoTargetKind::Example => RustCallerTargetKind::Example,
        RustCargoTargetKind::Test => RustCallerTargetKind::Test,
        RustCargoTargetKind::Bench => RustCallerTargetKind::Bench,
        RustCargoTargetKind::Build => {
            unreachable!("Cargo's automatic target classifier cannot return a build script")
        }
    }
}

/// Cargo's inferred target at `relative_root`, when the package's `auto*`
/// flags and edition enable that kind and no explicit target suppresses it.
///
/// This is the one predicate behind the automatic profile loop, the crate
/// inventory and duplicate-name reporting. `autobins = false`, an edition-2015
/// explicit target, or an explicit target with the same exact name or lexical
/// path all leave the root without an inferred target.
fn enabled_inferred_cargo_target(
    package: &RustCargoPackageFact,
    explicit_targets: &ExplicitTargetIdentities,
    edition: RustCargoEdition,
    relative_root: &Path,
) -> Option<(RustCargoTargetKind, String)> {
    let automatic = &package.automatic_targets;
    let has_explicit_target = automatic.has_explicit_target;
    let cargo_kind = auto_cargo_target_kind(
        relative_root,
        cargo_automatic_target_enabled(automatic.binaries, edition, has_explicit_target),
        cargo_automatic_target_enabled(automatic.examples, edition, has_explicit_target),
        cargo_automatic_target_enabled(automatic.tests, edition, has_explicit_target),
        cargo_automatic_target_enabled(automatic.benches, edition, has_explicit_target),
    )?;
    let name = inferred_cargo_target_name(cargo_kind, relative_root, &package.package_name)?;
    if explicit_targets.suppresses(
        automatic_caller_target_kind(cargo_kind),
        &name,
        relative_root,
    ) {
        return None;
    }
    Some((cargo_kind, name))
}

fn cargo_build_script_fact(
    package: &toml::Value,
    target_configuration_gaps: &mut Vec<String>,
) -> Option<PathBuf> {
    match cargo_build_script_path_state(package.get("build")) {
        CargoBuildScriptPathState::Path(path) => Some(path),
        CargoBuildScriptPathState::Disabled => None,
        CargoBuildScriptPathState::Invalid => {
            target_configuration_gaps.push("package.build is invalid".to_string());
            None
        }
    }
}

fn parse_cargo_edition(edition: &str) -> Result<RustCargoEdition, String> {
    match edition {
        "2015" => Ok(RustCargoEdition::Rust2015),
        "2018" => Ok(RustCargoEdition::Rust2018),
        "2021" => Ok(RustCargoEdition::Rust2021),
        "2024" => Ok(RustCargoEdition::Rust2024),
        _ => Err(format!("unsupported Cargo package edition: {edition}")),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedManifestMount {
    pub relative_path: PathBuf,
    pub content_oid: Oid,
    pub facts: RustCargoManifestFacts,
    document: RustCargoManifestDocument,
}

impl RustSelectedManifestMount {
    pub fn from_source(relative_path: impl Into<PathBuf>, source: &str) -> Result<Self, String> {
        Self::from_source_bytes(relative_path, source.as_bytes().to_vec().into_boxed_slice())
    }

    /// Construct a selected manifest from its exact UTF-8 source bytes.
    ///
    /// The bytes are retained privately so a store writer can persist the
    /// content that produced the facts, while consumers continue to receive
    /// the existing typed facts surface. The content OID is always computed
    /// from the retained bytes rather than accepted from a caller.
    pub fn from_source_bytes(
        relative_path: impl Into<PathBuf>,
        source_bytes: Box<[u8]>,
    ) -> Result<Self, String> {
        let document = RustCargoManifestDocument::from_source_bytes(source_bytes)?;
        Self::from_document(relative_path, document)
    }

    /// Rehydrate a selected manifest from bytes stored under a content OID.
    ///
    /// This verifies the cache's content-addressed boundary before parsing;
    /// normalized SQL facts must never be used to reconstruct unavailable
    /// source bytes.
    pub fn from_retained_source(
        relative_path: impl Into<PathBuf>,
        content_oid: Oid,
        source_bytes: Box<[u8]>,
    ) -> Result<Self, String> {
        let document = RustCargoManifestDocument::from_retained_source(content_oid, source_bytes)?;
        Self::from_document(relative_path, document)
    }

    pub fn from_document(
        relative_path: impl Into<PathBuf>,
        document: RustCargoManifestDocument,
    ) -> Result<Self, String> {
        document.validate_workspace_dependencies()?;
        let content_oid = document.content_oid();
        Ok(Self {
            relative_path: relative_path.into(),
            content_oid,
            facts: RustCargoManifestFacts::from_document(&document)?,
            document,
        })
    }

    /// Exact UTF-8 bytes used to compute `content_oid` and parse `facts`.
    pub fn source_bytes(&self) -> &[u8] {
        self.document.source_bytes()
    }

    /// The parsed Cargo document that produced this mount's facts.
    pub fn document(&self) -> &RustCargoManifestDocument {
        &self.document
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedSourceMount {
    pub relative_path: PathBuf,
    pub content_oid: Oid,
    pub facts: RustUsageFacts,
    pub resolution_facts: FileResolutionFacts,
}

/// Content-owned Rust topology inputs reconstructed from selected store rows.
///
/// Common root-path authority is deliberately absent: selected operations
/// read those exact mounted halves from the sealed resolution interior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedTopologySourceMount {
    pub relative_path: PathBuf,
    pub content_oid: Oid,
    pub facts: RustUsageFacts,
}

/// Immutable, canonical Rust topology inputs shared by one or more profiles.
///
/// Source and manifest mounts are validated and indexed by path for profile
/// discovery. Default resolution facts remain empty for topology inputs.
pub struct RustSelectedTopologyInput {
    sources: BTreeMap<PathBuf, RustSelectedSourceMount>,
    manifests: BTreeMap<PathBuf, RustSelectedManifestMount>,
}

impl RustSelectedTopologyInput {
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    pub fn manifest_count(&self) -> usize {
        self.manifests.len()
    }

    pub fn source_paths(&self) -> impl Iterator<Item = &Path> {
        self.sources.keys().map(PathBuf::as_path)
    }

    pub fn source_facts(&self, path: &Path) -> Option<&RustUsageFacts> {
        self.sources.get(path).map(|source| &source.facts)
    }
}

fn always_continue_selected_context(_: RustSelectedContextWork) -> bool {
    true
}

fn with_always_live_progress<T>(
    build: impl FnOnce(
        &mut fn(RustSelectedContextWork) -> bool,
    ) -> Result<RustSelectedBuildOutcome<T>, String>,
) -> Result<T, String> {
    let mut progress: fn(RustSelectedContextWork) -> bool = always_continue_selected_context;
    match build(&mut progress)? {
        RustSelectedBuildOutcome::Ready(value) => Ok(value),
        RustSelectedBuildOutcome::Stopped => {
            unreachable!("an always-live selected Rust build cannot stop")
        }
    }
}

/// Prepare canonical Rust topology inputs for one or more profiles.
pub fn prepare_rust_selected_topology_input(
    source_mounts: impl IntoIterator<Item = RustSelectedTopologySourceMount>,
    manifest_mounts: impl IntoIterator<Item = RustSelectedManifestMount>,
) -> Result<RustSelectedTopologyInput, String> {
    with_always_live_progress(|progress| {
        prepare_rust_selected_topology_input_with_progress(source_mounts, manifest_mounts, progress)
    })
}

pub fn prepare_rust_selected_topology_input_with_progress(
    source_mounts: impl IntoIterator<Item = RustSelectedTopologySourceMount>,
    manifest_mounts: impl IntoIterator<Item = RustSelectedManifestMount>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<RustSelectedTopologyInput>, String> {
    let RustSelectedBuildOutcome::Ready(sources) = unique_mounts(
        source_mounts
            .into_iter()
            .map(|mount| RustSelectedSourceMount {
                relative_path: mount.relative_path,
                content_oid: mount.content_oid,
                facts: mount.facts,
                resolution_facts: FileResolutionFacts::default(),
            }),
        |mount| &mount.relative_path,
        "source",
        progress,
    )?
    else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    let RustSelectedBuildOutcome::Ready(manifests) = unique_mounts(
        manifest_mounts,
        |mount| &mount.relative_path,
        "manifest",
        progress,
    )?
    else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    let RustSelectedBuildOutcome::Ready(()) =
        validate_selected_manifest_facts(&manifests, progress)?
    else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    for path in sources.keys().chain(manifests.keys()) {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        validate_selected_identity_path(path)?;
    }
    Ok(RustSelectedBuildOutcome::Ready(RustSelectedTopologyInput {
        sources,
        manifests,
    }))
}

fn validate_selected_identity_path(path: &Path) -> Result<(), String> {
    for component in path.components() {
        let Component::Normal(component) = component else {
            return Err(format!(
                "selected identity path is not normalized: {path:?}"
            ));
        };
        component
            .to_str()
            .ok_or_else(|| format!("selected identity path is not UTF-8: {path:?}"))?;
    }
    Ok(())
}

fn validate_selected_manifest_facts(
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<()>, String> {
    for manifest in manifests.values() {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        if manifest.facts.version != RUST_CARGO_MANIFEST_FACT_VERSION {
            return Err(format!(
                "unsupported Rust Cargo manifest fact version at {:?}: {}",
                manifest.relative_path, manifest.facts.version
            ));
        }
    }
    Ok(RustSelectedBuildOutcome::Ready(()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustCallerTargetKind {
    Library,
    Binary,
    Example,
    Test,
    Bench,
    Build,
    /// A Rust source file that no Cargo target owns. The file is its own
    /// single-file crate root: it has no dependency crates, and every route
    /// that leaves the file is a detached-profile gap.
    Detached,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCallerTargetProfile {
    pub manifest_path: PathBuf,
    pub target_kind: RustCallerTargetKind,
    /// Exact target root relative to the caller manifest directory.
    pub target_root: PathBuf,
    pub target_triple: String,
    pub cfg_atoms: BTreeSet<String>,
    pub features: BTreeSet<String>,
    /// Cargo target routing (including dev dependencies), distinct from the
    /// selected default cfg(test), which is enabled for every workspace member.
    pub test: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustSelectedActivation {
    Active,
    Inactive,
    Unknown,
}

impl RustCallerTargetProfile {
    pub fn activation(&self, condition: &RustCfgCondition) -> RustSelectedActivation {
        crate::cfg::activation(self, condition)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustTargetRootUnavailableReason {
    OutsideWorkspace,
    OutsidePackageUnsupported,
}

impl RustTargetRootUnavailableReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::OutsideWorkspace => "outside_workspace",
            Self::OutsidePackageUnsupported => "outside_package_unsupported",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustUnavailableTargetRoot {
    pub manifest_path: PathBuf,
    pub target_kind: RustCallerTargetKind,
    pub declared_root: PathBuf,
    pub normalized_root: Option<PathBuf>,
    pub reason: RustTargetRootUnavailableReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedWorkspaceProfiles {
    pub unavailable_roots: Vec<RustUnavailableTargetRoot>,
    pub profiles: Box<[RustCallerTargetProfile]>,
    pub target_inventory_complete: bool,
    /// Manifest-local causes that prevented complete target discovery.
    pub incomplete_reasons: Box<[String]>,
}

/// Enumerate every supported Cargo target from retained manifest facts.
///
/// The selected source inventory is exact, so explicit, inferred, and
/// auto-discovered target roots can be selected without consulting the live
/// filesystem. Unsupported target shapes remain an explicit completeness
/// boundary.
pub fn rust_selected_workspace_profiles(
    source_mounts: &[RustSelectedTopologySourceMount],
    manifest_mounts: &[RustSelectedManifestMount],
) -> Result<RustSelectedWorkspaceProfiles, String> {
    with_always_live_progress(|progress| {
        rust_selected_workspace_profiles_with_progress(source_mounts, manifest_mounts, progress)
    })
}

pub fn rust_selected_workspace_profiles_with_progress(
    source_mounts: &[RustSelectedTopologySourceMount],
    manifest_mounts: &[RustSelectedManifestMount],
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<RustSelectedWorkspaceProfiles>, String> {
    let RustSelectedBuildOutcome::Ready(input) =
        prepare_rust_selected_topology_input_with_progress(
            source_mounts.iter().cloned(),
            manifest_mounts.iter().cloned(),
            progress,
        )?
    else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    rust_selected_workspace_profiles_from_prepared_with_progress(&input, progress)
}

pub fn rust_selected_workspace_profiles_from_prepared(
    input: &RustSelectedTopologyInput,
) -> Result<RustSelectedWorkspaceProfiles, String> {
    with_always_live_progress(|progress| {
        rust_selected_workspace_profiles_from_prepared_with_progress(input, progress)
    })
}

pub fn rust_selected_workspace_profiles_from_prepared_with_progress(
    input: &RustSelectedTopologyInput,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<RustSelectedWorkspaceProfiles>, String> {
    let paths = input.sources.keys().map(PathBuf::as_path).collect();
    rust_workspace_profiles_from_paths_with_progress(&paths, &input.manifests, progress)
}

/// Enumerate Cargo unit roots from indexed paths and exact manifest documents.
/// Source bytes and content OIDs cannot affect target-kind discovery.
pub fn rust_selected_workspace_profiles_from_paths(
    paths: &BTreeSet<PathBuf>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
) -> Result<RustSelectedWorkspaceProfiles, String> {
    let paths = paths.iter().map(PathBuf::as_path).collect();
    with_always_live_progress(|progress| {
        rust_workspace_profiles_from_paths_with_progress(&paths, manifests, progress)
    })
}

/// Group each selected source under every ancestor directory at most
/// `AUTO_TARGET_MAX_DEPTH` levels above it. Only these roots can be automatic
/// Cargo targets, so a package's candidate scan visits its own bounded group
/// instead of every source below its directory.
fn target_directory_sources<'a>(
    source_paths: impl IntoIterator<Item = &'a Path>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Option<HashMap<&'a Path, Vec<&'a Path>>> {
    let mut sources = HashMap::<&Path, Vec<&Path>>::new();
    for source in source_paths {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return None;
        }
        let mut directory = source.parent();
        for _ in 0..AUTO_TARGET_MAX_DEPTH {
            if !progress(RustSelectedContextWork::ScopeNode) {
                return None;
            }
            let Some(candidate) = directory else {
                break;
            };
            sources.entry(candidate).or_default().push(source);
            directory = candidate.parent();
        }
    }
    Some(sources)
}

fn rust_workspace_profiles_from_paths_with_progress(
    source_paths_for_check: &BTreeSet<&Path>,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<RustSelectedWorkspaceProfiles>, String> {
    let mut source_paths = BTreeSet::new();
    for &source in source_paths_for_check {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        source_paths.insert(source);
    }
    let Some(sources_by_target_directory) =
        target_directory_sources(source_paths_for_check.iter().copied(), progress)
    else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    let reasons = target_discovery::target_discovery_reasons(
        manifests,
        source_paths_for_check,
        &Default::default(),
        &target_discovery::cargo_manifest_documents(manifests),
    );
    // The inventory is complete exactly when nothing names a gap, so every
    // way to leave it incomplete has to say why.
    let mut incomplete_reasons = reasons.into_values().flatten().collect::<BTreeSet<_>>();
    let Some(invalid_target_reasons) = target_discovery::invalid_cargo_target_gaps(
        manifests,
        source_paths_for_check,
        &sources_by_target_directory,
        progress,
    ) else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    incomplete_reasons.extend(invalid_target_reasons.into_values().flatten());

    let mut profiles = Vec::new();
    let mut unavailable_roots = Vec::new();
    for manifest in manifests.values() {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        let Some(package) = &manifest.facts.package else {
            continue;
        };
        let directory = manifest.relative_path.parent().unwrap_or(Path::new(""));
        let RustSelectedBuildOutcome::Ready(excluded) =
            cargo_package_is_excluded_from_selected_workspace(manifest, manifests, progress)?
        else {
            return Ok(RustSelectedBuildOutcome::Stopped);
        };
        if excluded && package.edition == RustCargoPackageEdition::Workspace {
            continue;
        }
        let RustSelectedBuildOutcome::Ready(edition) =
            effective_cargo_edition(&manifest.relative_path, manifests, progress)?
        else {
            return Ok(RustSelectedBuildOutcome::Stopped);
        };
        if cargo_library_target_enabled(package) {
            add_selected_target_profiles(
                &mut profiles,
                &mut unavailable_roots,
                &source_paths,
                &manifest.relative_path,
                TargetCandidate {
                    kind: RustCallerTargetKind::Library,
                    path: &package.library_path,
                    test_profile_enabled: true,
                },
            );
        }
        for gap in &package.target_configuration_gaps {
            incomplete_reasons.insert(format!("{}: {gap}", manifest.relative_path.display()));
        }
        for target in &package.explicit_targets {
            for candidate in target.candidate_paths.iter() {
                if !progress(RustSelectedContextWork::ScopeNode) {
                    return Ok(RustSelectedBuildOutcome::Stopped);
                }
                add_selected_target_profiles(
                    &mut profiles,
                    &mut unavailable_roots,
                    &source_paths,
                    &manifest.relative_path,
                    TargetCandidate {
                        kind: target.kind,
                        path: candidate,
                        test_profile_enabled: target.test_profile_enabled,
                    },
                );
            }
        }
        if let Some(build_script) = package.build_script.as_deref() {
            add_selected_target_profiles(
                &mut profiles,
                &mut unavailable_roots,
                &source_paths,
                &manifest.relative_path,
                TargetCandidate {
                    kind: RustCallerTargetKind::Build,
                    path: build_script,
                    test_profile_enabled: false,
                },
            );
        }
        let explicit_targets = ExplicitTargetIdentities::new(package);
        for source in sources_by_target_directory
            .get(directory)
            .into_iter()
            .flatten()
        {
            if !progress(RustSelectedContextWork::ScopeNode) {
                return Ok(RustSelectedBuildOutcome::Stopped);
            }
            let target_root = source
                .strip_prefix(directory)
                .expect("target-directory grouping keeps sources below the directory");
            // Cargo's auto flags, edition and explicit suppression decide
            // whether this root is an inferred target at all. Do it here so
            // no phantom profile is ever created.
            let Some((cargo_kind, _)) =
                enabled_inferred_cargo_target(package, &explicit_targets, edition, target_root)
            else {
                continue;
            };
            add_default_workspace_profiles(
                &mut profiles,
                &manifest.relative_path,
                automatic_caller_target_kind(cargo_kind),
                target_root.to_path_buf(),
                true,
            );
        }
    }
    profiles.sort_by(|left, right| {
        left.manifest_path
            .cmp(&right.manifest_path)
            .then_with(|| left.target_kind.cmp(&right.target_kind))
            .then_with(|| left.target_root.cmp(&right.target_root))
            .then_with(|| left.test.cmp(&right.test))
    });
    profiles.dedup();
    let target_inventory_complete = incomplete_reasons.is_empty() && unavailable_roots.is_empty();
    Ok(RustSelectedBuildOutcome::Ready(
        RustSelectedWorkspaceProfiles {
            unavailable_roots,
            profiles: profiles.into_boxed_slice(),
            target_inventory_complete,
            incomplete_reasons: incomplete_reasons.into_iter().collect(),
        },
    ))
}

/// Cargo's legacy rule: in edition 2015, declaring any target at all turns off
/// automatic discovery of that kind. It covers binaries, examples, tests and
/// benches, and not the library, which is why the library has its own rule
/// below.
fn cargo_automatic_target_enabled(
    configured: Option<bool>,
    edition: RustCargoEdition,
    has_explicit_target: bool,
) -> bool {
    cargo_auto_target_enabled(
        configured,
        edition == RustCargoEdition::Rust2015,
        has_explicit_target,
    )
}

/// Conservative proof of the inferred target layouts a selected manifest may own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RustPackageInferredLayoutPolicy {
    pub is_proven_virtual_workspace: bool,
    pub auto_bins: bool,
    pub auto_examples: bool,
    pub auto_tests: bool,
    pub auto_benches: bool,
}

impl Default for RustPackageInferredLayoutPolicy {
    fn default() -> Self {
        Self {
            is_proven_virtual_workspace: false,
            auto_bins: true,
            auto_examples: true,
            auto_tests: true,
            auto_benches: true,
        }
    }
}

/// Unknown manifests and unresolved defaults retain all possible layouts.
pub fn rust_package_inferred_layout_policy(
    manifest_path: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
) -> RustPackageInferredLayoutPolicy {
    let Some(mount) = manifests.get(manifest_path) else {
        return RustPackageInferredLayoutPolicy::default();
    };
    let Some(package) = mount.facts.package.as_ref() else {
        if mount.document().get("package").is_none()
            && mount
                .document()
                .get("workspace")
                .is_some_and(toml::Value::is_table)
        {
            return RustPackageInferredLayoutPolicy {
                is_proven_virtual_workspace: true,
                auto_bins: false,
                auto_examples: false,
                auto_tests: false,
                auto_benches: false,
            };
        }
        return RustPackageInferredLayoutPolicy::default();
    };
    if !package.target_configuration_gaps.is_empty() {
        return RustPackageInferredLayoutPolicy::default();
    }
    let edition = match effective_cargo_edition(manifest_path, manifests, &mut |_| true) {
        Ok(RustSelectedBuildOutcome::Ready(edition)) => Some(edition),
        _ => None,
    };
    let automatic = &package.automatic_targets;
    let enabled = |key: &str, explicit: Option<bool>| {
        if let Some(value) = explicit {
            return value;
        }
        if mount
            .document()
            .get("package")
            .and_then(|value| value.get(key))
            .is_some()
        {
            return true;
        }
        edition.is_none_or(|edition| {
            cargo_automatic_target_enabled(None, edition, automatic.has_explicit_target)
        })
    };
    RustPackageInferredLayoutPolicy {
        is_proven_virtual_workspace: false,
        auto_bins: enabled("autobins", automatic.binaries),
        auto_examples: enabled("autoexamples", automatic.examples),
        auto_tests: enabled("autotests", automatic.tests),
        auto_benches: enabled("autobenches", automatic.benches),
    }
}

/// A package's library is `src/lib.rs` in every edition, whatever else the
/// manifest declares, unless `[lib]` names another path or `autolib = false`.
///
/// Measured against Cargo 1.96 rather than read from the documentation: a
/// package with `edition = "2015"`, an explicit `[[bin]] path = "src/cli.rs"`,
/// and both `src/lib.rs` and `src/main.rs` present reports targets
/// `[legacy: lib (lib.rs), legacy-cli: bin (cli.rs)]` under
/// `cargo metadata --no-deps`. The implicit `main.rs` binary is dropped by the
/// legacy rule; the library is not. Under 2021 all three appear.
///
/// Routing the library through [`cargo_automatic_target_enabled`] therefore
/// left every 2015 package that declares a binary with no library target at
/// all. Its `src/lib.rs` became a `detached` topology, and a detached crate key
/// is one `narrow_forward_scope_to_crates` declines to narrow, so those
/// requests resolved against the whole selection.
fn cargo_library_target_enabled(package: &RustCargoPackageFact) -> bool {
    package.automatic_targets.library_explicit
        || cargo_library_autodiscovery_enabled(package.automatic_targets.library)
}

struct TargetCandidate<'a> {
    kind: RustCallerTargetKind,
    path: &'a Path,
    test_profile_enabled: bool,
}

/// One target candidate resolved from its manifest directory, in the two forms
/// profile discovery and the crate inventory need. `package_root` is the
/// manifest-relative normalized root that profiles store.
///
/// Both sites must use this resolution: a candidate can leave the package
/// lexically and come back by name (`path = "../pkg/tools/cli.rs"` in
/// `pkg/Cargo.toml`), which normalizes to `pkg/tools/cli.rs` from the manifest
/// directory but not from an empty base.
enum TargetCandidateRoot {
    Available {
        workspace_root: PathBuf,
        package_root: PathBuf,
    },
    OutsideWorkspace,
    OutsidePackage {
        workspace_root: PathBuf,
    },
}

fn resolve_target_candidate_root(directory: &Path, candidate: &Path) -> TargetCandidateRoot {
    match normalize_selected_path(directory, candidate) {
        None => TargetCandidateRoot::OutsideWorkspace,
        Some(workspace_root) => match workspace_root.strip_prefix(directory) {
            Ok(package_root) => {
                let package_root = package_root.to_path_buf();
                TargetCandidateRoot::Available {
                    workspace_root,
                    package_root,
                }
            }
            Err(_) => TargetCandidateRoot::OutsidePackage { workspace_root },
        },
    }
}

fn add_selected_target_profiles(
    profiles: &mut Vec<RustCallerTargetProfile>,
    unavailable_roots: &mut Vec<RustUnavailableTargetRoot>,
    source_paths: &BTreeSet<&Path>,
    manifest_path: &Path,
    candidate: TargetCandidate<'_>,
) {
    let directory = manifest_path.parent().unwrap_or(Path::new(""));
    let (workspace_root, package_root) =
        match resolve_target_candidate_root(directory, candidate.path) {
            TargetCandidateRoot::Available {
                workspace_root,
                package_root,
            } => (workspace_root, package_root),
            TargetCandidateRoot::OutsideWorkspace => {
                unavailable_roots.push(RustUnavailableTargetRoot {
                    manifest_path: manifest_path.to_path_buf(),
                    target_kind: candidate.kind,
                    declared_root: candidate.path.to_path_buf(),
                    normalized_root: None,
                    reason: RustTargetRootUnavailableReason::OutsideWorkspace,
                });
                return;
            }
            TargetCandidateRoot::OutsidePackage { workspace_root } => {
                unavailable_roots.push(RustUnavailableTargetRoot {
                    manifest_path: manifest_path.to_path_buf(),
                    target_kind: candidate.kind,
                    declared_root: candidate.path.to_path_buf(),
                    normalized_root: Some(workspace_root),
                    reason: RustTargetRootUnavailableReason::OutsidePackageUnsupported,
                });
                return;
            }
        };
    // Absent optional autodiscovery candidates are not targets; required absent roots have discovery reasons.
    if source_paths.contains(workspace_root.as_path()) {
        add_default_workspace_profiles(
            profiles,
            manifest_path,
            candidate.kind,
            package_root,
            candidate.test_profile_enabled,
        );
    }
}

fn add_default_workspace_profiles(
    profiles: &mut Vec<RustCallerTargetProfile>,
    manifest_path: &Path,
    kind: RustCallerTargetKind,
    target_root: PathBuf,
    test_profile_enabled: bool,
) {
    let test_profiles: &[bool] = match kind {
        RustCallerTargetKind::Library => &[false, true],
        RustCallerTargetKind::Binary | RustCallerTargetKind::Example => {
            if test_profile_enabled {
                &[false, true]
            } else {
                &[false]
            }
        }
        RustCallerTargetKind::Test | RustCallerTargetKind::Bench => &[true],
        RustCallerTargetKind::Build | RustCallerTargetKind::Detached => &[false],
    };
    for &test in test_profiles {
        profiles.push(default_workspace_profile(
            manifest_path,
            kind,
            target_root.clone(),
            test,
        ));
    }
}

fn default_workspace_profile(
    manifest_path: &Path,
    target_kind: RustCallerTargetKind,
    target_root: PathBuf,
    test: bool,
) -> RustCallerTargetProfile {
    RustCallerTargetProfile {
        manifest_path: manifest_path.to_path_buf(),
        target_kind,
        target_root,
        target_triple: "selected-workspace-unspecified".to_string(),
        cfg_atoms: crate::cfg::default_cfg_atoms(),
        features: BTreeSet::new(),
        test,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedModuleEdge {
    pub crate_root: PathBuf,
    pub declaring_file: PathBuf,
    pub target_file: PathBuf,
    /// Canonical source declaration which introduced this module edge. The
    /// file root has no edge; module continuation joins this identity before
    /// consulting the selected module path.
    pub declaration: Option<SourceDeclarationId>,
    pub declaring_module_segments: Box<[String]>,
    pub module_segments: Box<[String]>,
    pub visibility: RustVisibility,
    pub imports_macros: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedDependencyEdge {
    pub source_crate_root: PathBuf,
    pub exposed_name: String,
    pub target_crate_root: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedModuleActivation {
    pub file: PathBuf,
    pub module_name: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub activation: RustSelectedActivation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustSelectedRootRouteKind {
    Module,
    ExternCrate,
    NamedUse,
    GlobUse,
    LocalNamedUse,
    LocalGlobUse,
    NamedReexport,
    GlobReexport,
    ExportedMacro,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedRootRoute {
    pub file: PathBuf,
    /// Selected structured module path at which this route is declared.
    pub owner_module_segments: Box<[String]>,
    /// Common-resolution attachment scope for routes that participate in a
    /// selected import half. Macro-generated unsupported scopes remain absent.
    pub owner_resolution_scope: Option<ResolutionScopeId>,
    pub route: String,
    pub route_segments: Option<Box<[String]>>,
    /// Structural anchor at which this route starts. The marker is semantic:
    /// it must remain distinct from an otherwise identical bare route when
    /// selected topology chooses a destination.
    pub anchor: ResolutionRootImportAnchor,
    pub local_name: Option<String>,
    pub target_name: Option<String>,
    pub kind: RustSelectedRootRouteKind,
    pub visibility: RustVisibility,
    /// Canonical declaration for a synthetic selected module route. Import,
    /// macro, and other non-module routes have no module declaration.
    pub declaration: Option<SourceDeclarationId>,
    /// Source import ordinal for real import routes. Synthetic module and
    /// exported-macro routes have no corresponding import declaration.
    pub source_import_ordinal: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedRootBridge {
    pub source_file: PathBuf,
    pub source_import_site: ResolutionSiteId,
    /// Exact source import declaration, independent of its terminal export name.
    pub source_import_ordinal: usize,
    pub source_root_scope: ResolutionScopeId,
    pub anchor: ResolutionRootImportAnchor,
    pub target_file: PathBuf,
    pub target_root_scope: ResolutionScopeId,
    pub route: Box<[String]>,
    pub source_name: String,
    pub target_name: String,
    pub namespace: ResolutionNamespace,
    /// Exact source declaration authority for the terminal target.  This is
    /// optional only for the legacy topology test constructors; production
    /// selected Rust routes must carry it before a restricted target is
    /// admitted.
    pub declaration_authority: Option<RustSelectedDeclarationAuthority>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedRootImportAuthority {
    pub source_file: PathBuf,
    pub source_module_segments: Box<[String]>,
    pub source_root_scope: ResolutionScopeId,
    pub route: Box<[String]>,
    /// Structural anchor retained from the source import.
    pub anchor: ResolutionRootImportAnchor,
    pub source_name: String,
    pub target_name: String,
    pub namespace: ResolutionNamespace,
    /// Source import ordinal for a real import authority. Positioned root
    /// references are demand authorities, not import declarations.
    pub source_import_ordinal: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedRootExportAuthority {
    pub target_file: PathBuf,
    pub target_module_segments: Box<[String]>,
    pub target_root_scope: ResolutionScopeId,
    pub name: String,
    pub namespace: ResolutionNamespace,
    /// Exact source declaration authority for this terminal.  The root token
    /// is shared by scope and namespace and is never an identity join. `None`
    /// is unavailable authority and must be rejected by the operation; it is
    /// never an unrestricted/public fallback.
    pub declaration_authority: Option<RustSelectedDeclarationAuthority>,
}

/// Source-owned authority for one selected Rust declaration.  The operation
/// obtains this record through `resolution_semantic_sites.source_site`, then
/// `source_native_declaration_bridges.declaration_id`, and finally the Rust
/// declaration-property row.  Names and parser-unit keys are deliberately not
/// part of this identity contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedDeclarationAuthority {
    pub source_site: ResolutionSiteId,
    pub declaration: SourceDeclarationId,
    pub crate_root: PathBuf,
    pub declaring_module_segments: Box<[String]>,
    pub visibility: RustVisibility,
}

impl Ord for RustSelectedDeclarationAuthority {
    fn cmp(&self, other: &Self) -> Ordering {
        self.source_site
            .cmp(&other.source_site)
            .then_with(|| self.declaration.get().cmp(&other.declaration.get()))
            .then_with(|| self.crate_root.cmp(&other.crate_root))
            .then_with(|| {
                self.declaring_module_segments
                    .cmp(&other.declaring_module_segments)
            })
            .then_with(|| self.visibility.cmp(&other.visibility))
    }
}

impl PartialOrd for RustSelectedDeclarationAuthority {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl RustSelectedDeclarationAuthority {
    pub fn reaches(
        &self,
        requester_crate_root: &Path,
        requester_module_segments: &[String],
    ) -> bool {
        rust_declaration_visibility_reaches(
            &self.visibility,
            self.crate_root == requester_crate_root,
            requester_module_segments,
            &self.declaring_module_segments,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedRootBridgeTopology {
    pub source_file: PathBuf,
    pub source_root_scope: ResolutionScopeId,
    pub target_file: PathBuf,
    pub target_root_scope: ResolutionScopeId,
    pub route: Box<[String]>,
    /// Structural anchor retained through bridge identity.
    pub anchor: ResolutionRootImportAnchor,
    pub source_name: String,
    pub target_name: String,
    pub namespace: ResolutionNamespace,
    /// Source import ordinal retained through topology deduplication.
    pub source_import_ordinal: Option<usize>,
    /// `None` is an operationally unavailable endpoint, never an allow-all
    /// result. The selected operation rejects such a bridge before composing
    /// a root descriptor.
    pub declaration_authority: Option<RustSelectedDeclarationAuthority>,
}

/// A selected bridge before the eager candidate-union projection forgets
/// which requester placement and source import justified it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedRootBridgeExposure {
    pub requester: RustSelectedTargetMembership,
    pub source_import: RustSelectedRootImportAuthority,
    pub bridge: RustSelectedRootBridgeTopology,
}

/// Structured file-local module path for one persisted module scope.
pub fn rust_selected_module_scope_segments(
    facts: &RustModuleRouteFacts,
    scope: usize,
) -> Box<[String]> {
    let mut segments = Vec::new();
    let mut current = Some(scope);
    while let Some(index) = current {
        assert!(index < facts.scopes.len(), "Rust module route has no scope");
        let scope_fact = &facts.scopes[index];
        if !scope_fact.module_name.is_empty() {
            segments.push(scope_fact.module_name.clone());
        }
        current = scope_fact.parent;
    }
    segments.reverse();
    segments.into_boxed_slice()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedMacroVisibility {
    pub file: PathBuf,
    pub declaration: SourceDeclarationId,
    pub name: String,
    pub visible_after: usize,
    pub scope_start: usize,
    pub scope_end: usize,
    pub exported: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedIncludeSplice {
    pub host_file: PathBuf,
    pub included_file: PathBuf,
    pub host_module: String,
    pub include_start: usize,
    pub host_bindings: Box<[RustIncludeHostBindingFact]>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustSelectedTargetMembership {
    pub crate_root: PathBuf,
    pub file: PathBuf,
    pub edition: RustCargoEdition,
    pub module_segments: Box<[String]>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RustSelectedContextGap {
    ExternalDependency {
        source_crate_root: PathBuf,
        exposed_name: String,
    },
    UnknownActivation {
        file: PathBuf,
        start_byte: usize,
    },
    UnsupportedMacroGeneratedModule {
        file: PathBuf,
        start_byte: usize,
    },
    CyclicModuleRoute {
        file: PathBuf,
        start_byte: usize,
    },
    CyclicInclude {
        file: PathBuf,
        include_start: usize,
    },
    InvalidMountedPath {
        path: PathBuf,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustSelectedContext {
    pub profile: RustCallerTargetProfile,
    pub identity: Oid,
    pub target_roots: BTreeSet<PathBuf>,
    /// Actual module placements at each selected file's content root. Inline
    /// memberships extend one of these roots with file-local module segments.
    pub file_root_memberships: BTreeSet<RustSelectedTargetMembership>,
    pub target_memberships: BTreeSet<RustSelectedTargetMembership>,
    pub reachable_files: BTreeSet<PathBuf>,
    pub dependency_edges: Box<[RustSelectedDependencyEdge]>,
    pub module_edges: Box<[RustSelectedModuleEdge]>,
    pub module_activations: Box<[RustSelectedModuleActivation]>,
    pub root_routes: Box<[RustSelectedRootRoute]>,
    pub root_bridges: Box<[RustSelectedRootBridge]>,
    pub macro_visibility: Box<[RustSelectedMacroVisibility]>,
    pub include_splices: Box<[RustSelectedIncludeSplice]>,
    pub gaps: BTreeSet<RustSelectedContextGap>,
}

/// Resolve a detached file's edition from the acquired enclosing Cargo view.
/// Failed acquisitions must remain in `unavailable_manifests`: absence from the
/// successful mount map alone cannot distinguish missing bytes from no manifest.
/// Package editions use the same validated inheritance as ordinary Cargo units.
pub fn rust_detached_edition(
    source: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    unavailable_manifests: &BTreeMap<PathBuf, String>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<RustCargoEdition>, String> {
    for directory in source.parent().into_iter().flat_map(Path::ancestors) {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        let path = directory.join("Cargo.toml");
        if let Some(cause) = unavailable_manifests.get(&path) {
            // Joined and normalized paths carry the platform separator; render
            // the workspace-relative spelling so the prose is the same on Windows.
            return Err(format!(
                "detached Rust edition unavailable at {:?}: {cause}",
                workspace_relative_slash_path(&path)
            ));
        }
        let Some(manifest) = manifests.get(&path) else {
            continue;
        };
        if let Some(package) = &manifest.facts.package {
            if package.edition == RustCargoPackageEdition::Workspace {
                if let Some(workspace_path) = package.workspace_path.as_deref() {
                    // An explicit workspace cannot be superseded by an ancestor.
                    // Resolve it exactly as cargo_edition_workspace does.
                    let workspace_directory = normalize_selected_path(directory, workspace_path)
                        .ok_or_else(|| "detached Rust edition unavailable: Cargo package workspace path escapes selected inventory".to_owned())?;
                    let workspace_manifest = workspace_directory.join("Cargo.toml");
                    if let Some(cause) = unavailable_manifests.get(&workspace_manifest) {
                        return Err(format!(
                            "detached Rust edition unavailable at {:?}: {cause}",
                            workspace_relative_slash_path(&workspace_manifest)
                        ));
                    }
                } else {
                    let RustSelectedBuildOutcome::Ready(workspace) =
                        cargo_edition_workspace(&path, manifests, progress).map_err(|cause| {
                            format!("detached Rust edition unavailable: {cause}")
                        })?
                    else {
                        return Ok(RustSelectedBuildOutcome::Stopped);
                    };
                    // An unacquired nearer manifest may establish the governing
                    // workspace. Do not inherit a distant workspace's edition past it.
                    for ancestor in directory.ancestors() {
                        if !progress(RustSelectedContextWork::ScopeNode) {
                            return Ok(RustSelectedBuildOutcome::Stopped);
                        }
                        let ancestor_manifest = ancestor.join("Cargo.toml");
                        if let Some(cause) = unavailable_manifests.get(&ancestor_manifest) {
                            return Err(format!(
                                "detached Rust edition unavailable at {:?}: {cause}",
                                workspace_relative_slash_path(&ancestor_manifest)
                            ));
                        }
                        if workspace
                            .is_some_and(|workspace| workspace.relative_path == ancestor_manifest)
                        {
                            break;
                        }
                    }
                }
            }
            return effective_cargo_edition(&path, manifests, progress)
                .map_err(|cause| format!("detached Rust edition unavailable: {cause}"));
        }
        if manifest.facts.is_workspace {
            return Ok(RustSelectedBuildOutcome::Ready(
                manifest
                    .facts
                    .workspace_package_edition
                    .unwrap_or(DETACHED_DEFAULT_EDITION),
            ));
        }
    }
    Ok(RustSelectedBuildOutcome::Ready(DETACHED_DEFAULT_EDITION))
}

/// Engine policy for detached files without an enclosing edition (rust-analyzer).
pub const DETACHED_DEFAULT_EDITION: RustCargoEdition = RustCargoEdition::Rust2024;

fn effective_cargo_edition(
    manifest_path: &Path,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<RustCargoEdition>, String> {
    if !progress(RustSelectedContextWork::ScopeNode) {
        return Ok(RustSelectedBuildOutcome::Stopped);
    }
    let manifest = &manifests[manifest_path];
    let package = manifest
        .facts
        .package
        .as_ref()
        .ok_or_else(|| format!("selected target manifest has no package: {manifest_path:?}"))?;
    match package.edition {
        RustCargoPackageEdition::Explicit(edition) => {
            return Ok(RustSelectedBuildOutcome::Ready(edition));
        }
        RustCargoPackageEdition::Workspace => {}
    }
    let RustSelectedBuildOutcome::Ready(workspace) =
        cargo_edition_workspace(manifest_path, manifests, progress)?
    else {
        return Ok(RustSelectedBuildOutcome::Stopped);
    };
    let workspace = workspace.ok_or_else(|| {
        format!("workspace-inherited Cargo edition has no selected workspace: {manifest_path:?}")
    })?;
    workspace
        .facts
        .workspace_package_edition
        .ok_or_else(|| format!("workspace-inherited Cargo edition is absent: {manifest_path:?}"))
        .map(RustSelectedBuildOutcome::Ready)
}

/// The acquired workspace that supplies a package's inherited edition.
/// Detached reads also need its boundary to check intervening acquisitions.
fn cargo_edition_workspace<'a>(
    manifest_path: &Path,
    manifests: &'a BTreeMap<PathBuf, RustSelectedManifestMount>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<Option<&'a RustSelectedManifestMount>>, String> {
    let package = manifests[manifest_path]
        .facts
        .package
        .as_ref()
        .expect("edition inheritance has package facts");
    let package_directory = manifest_path.parent().unwrap_or(Path::new(""));
    let workspace = if let Some(workspace_path) = package.workspace_path.as_deref() {
        let directory = normalize_selected_path(package_directory, workspace_path)
            .ok_or_else(|| "Cargo package workspace path escapes selected inventory".to_string())?;
        let path = directory.join("Cargo.toml");
        manifests.get(&path)
    } else {
        let mut selected = None;
        for (path, candidate) in manifests {
            if !progress(RustSelectedContextWork::ScopeNode) {
                return Ok(RustSelectedBuildOutcome::Stopped);
            }
            let workspace_directory = path.parent().unwrap_or(Path::new(""));
            let contains_package = candidate.facts.is_workspace
                && cargo_workspace_claims_package(
                    workspace_directory,
                    &candidate.facts,
                    package_directory,
                );
            if contains_package {
                let depth = path.components().count();
                if selected.is_none_or(|(selected_depth, _)| depth > selected_depth) {
                    selected = Some((depth, candidate));
                }
            }
        }
        selected.map(|(_, manifest)| manifest)
    };
    Ok(RustSelectedBuildOutcome::Ready(workspace))
}

/// Whether one `[workspace]` manifest claims the package in `package_directory`.
///
/// Excludes name literal workspace-relative directories, including their
/// descendants. Cargo does not expand wildcards in `exclude`. Nested checkouts
/// establish their own workspace boundary with their own `[workspace]`; callers
/// choose the nearest workspace before asking whether it claims a package.
fn cargo_workspace_claims_package(
    workspace_directory: &Path,
    facts: &RustCargoManifestFacts,
    package_directory: &Path,
) -> bool {
    if !package_directory.starts_with(workspace_directory) {
        return false;
    }
    let Ok(relative) = package_directory.strip_prefix(workspace_directory) else {
        return false;
    };
    !facts
        .workspace_excludes
        .iter()
        .any(|excluded| crate::cargo_routes::cargo_workspace_exclude_covers(excluded, relative))
}

/// An excluded package is outside the enclosing workspace, even when its
/// invalid manifest tries to inherit fields from that workspace. Keep it out
/// of this workspace's target inventory so one excluded manifest cannot
/// suppress the valid member topologies.
fn cargo_package_is_excluded_from_selected_workspace(
    manifest: &RustSelectedManifestMount,
    manifests: &BTreeMap<PathBuf, RustSelectedManifestMount>,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<bool>, String> {
    let directory = manifest.relative_path.parent().unwrap_or(Path::new(""));
    let workspace = if let Some(workspace_path) = manifest
        .facts
        .package
        .as_ref()
        .and_then(|package| package.workspace_path.as_deref())
    {
        let directory = normalize_selected_path(directory, workspace_path)
            .ok_or_else(|| "Cargo package workspace path escapes selected inventory".to_string())?;
        manifests.get(&directory.join("Cargo.toml"))
    } else {
        let mut nearest = None;
        for (path, candidate) in manifests {
            if !progress(RustSelectedContextWork::ScopeNode) {
                return Ok(RustSelectedBuildOutcome::Stopped);
            }
            if !candidate.facts.is_workspace {
                continue;
            }
            let workspace_directory = path.parent().unwrap_or(Path::new(""));
            if directory.starts_with(workspace_directory)
                && nearest.is_none_or(|(depth, _): (usize, &RustSelectedManifestMount)| {
                    path.components().count() > depth
                })
            {
                nearest = Some((path.components().count(), candidate));
            }
        }
        nearest.map(|(_, candidate)| candidate)
    };
    let Some(workspace) = workspace else {
        return Ok(RustSelectedBuildOutcome::Ready(false));
    };
    Ok(RustSelectedBuildOutcome::Ready(
        !cargo_workspace_claims_package(
            workspace.relative_path.parent().unwrap_or(Path::new("")),
            &workspace.facts,
            directory,
        ),
    ))
}

/// Apply terminal Rust item visibility after module-route visibility has been
/// checked.  A public module path does not make a private terminal item
/// public, and restricted item visibility never crosses a crate boundary.
pub fn rust_declaration_visibility_reaches(
    visibility: &RustVisibility,
    same_crate: bool,
    requester_module: &[String],
    declaring_module: &[String],
) -> bool {
    if *visibility == RustVisibility::Public {
        return true;
    }
    if !same_crate {
        return false;
    }
    let scope = match visibility {
        RustVisibility::Public | RustVisibility::Crate => return true,
        RustVisibility::Private | RustVisibility::SelfModule => declaring_module,
        RustVisibility::SuperModule => declaring_module
            .split_last()
            .map_or(declaring_module, |(_, parent)| parent),
        RustVisibility::InPath(path) => {
            let Some(scope) = resolve_visibility_scope(declaring_module, path) else {
                return false;
            };
            return requester_module.starts_with(&scope);
        }
    };
    requester_module.starts_with(scope)
}

fn resolve_visibility_scope(declaring_module: &[String], path: &[String]) -> Option<Box<[String]>> {
    let first = path.first()?;
    let mut scope = match first.as_str() {
        "crate" => Vec::new(),
        "self" | "super" => declaring_module.to_vec(),
        _ => return Some(path.to_vec().into_boxed_slice()),
    };
    let mut position = 0;
    while path
        .get(position)
        .is_some_and(|segment| matches!(segment.as_str(), "self" | "super"))
    {
        if path[position] == "super" {
            scope.pop()?;
        }
        position += 1;
    }
    if first == "crate" {
        position = 1;
    }
    scope.extend(path[position..].iter().cloned());
    Some(scope.into_boxed_slice())
}

fn unique_mounts<T>(
    mounts: impl IntoIterator<Item = T>,
    path_of: impl Fn(&T) -> &PathBuf,
    label: &str,
    progress: &mut impl FnMut(RustSelectedContextWork) -> bool,
) -> Result<RustSelectedBuildOutcome<BTreeMap<PathBuf, T>>, String> {
    let mut by_path = BTreeMap::new();
    for mount in mounts {
        if !progress(RustSelectedContextWork::ScopeNode) {
            return Ok(RustSelectedBuildOutcome::Stopped);
        }
        let path = path_of(&mount).clone();
        if path.is_absolute()
            || normalize_selected_path(Path::new(""), &path).as_ref() != Some(&path)
        {
            return Err(format!("{label} mount path is not normalized: {path:?}"));
        }
        if by_path.insert(path.clone(), mount).is_some() {
            return Err(format!("duplicate selected {label} mount: {path:?}"));
        }
    }
    Ok(RustSelectedBuildOutcome::Ready(by_path))
}

fn has_same_package_library_dependency(
    target_kind: RustCallerTargetKind,
    package: &RustCargoPackageFact,
) -> bool {
    !matches!(
        target_kind,
        RustCallerTargetKind::Library
            | RustCallerTargetKind::Build
            | RustCallerTargetKind::Detached
    ) && cargo_library_target_enabled(package)
}

impl RustCallerTargetKind {
    /// The target kind a persisted Rust route row names.
    pub fn from_route_row_kind(kind: &str) -> Option<Self> {
        match kind {
            "lib" => Some(Self::Library),
            "bin" => Some(Self::Binary),
            "example" => Some(Self::Example),
            "test" => Some(Self::Test),
            "bench" => Some(Self::Bench),
            "build" => Some(Self::Build),
            "detached" => Some(Self::Detached),
            _ => None,
        }
    }
}

impl From<crate::cargo_routes::RustCargoDependencyKind> for RustCargoDependencyKind {
    fn from(kind: crate::cargo_routes::RustCargoDependencyKind) -> Self {
        match kind {
            crate::cargo_routes::RustCargoDependencyKind::Normal => Self::Normal,
            crate::cargo_routes::RustCargoDependencyKind::Development => Self::Development,
            crate::cargo_routes::RustCargoDependencyKind::Build => Self::Build,
        }
    }
}

/// Whether a dependency of `kind` declared for the target named by a persisted
/// route row is available to that target's production compilation.
pub fn dependency_available_to_route_target(
    kind: RustCargoDependencyKind,
    target_kind: &str,
) -> bool {
    let Some(target) = RustCallerTargetKind::from_route_row_kind(target_kind) else {
        return false;
    };
    dependency_available(kind, target, false)
}

pub(crate) fn dependency_available(
    kind: RustCargoDependencyKind,
    target: RustCallerTargetKind,
    test: bool,
) -> bool {
    // A detached file belongs to no Cargo target, so no manifest dependency
    // table applies to it.
    if target == RustCallerTargetKind::Detached {
        return false;
    }
    match kind {
        RustCargoDependencyKind::Normal => target != RustCallerTargetKind::Build,
        RustCargoDependencyKind::Development => {
            test || matches!(
                target,
                RustCallerTargetKind::Example
                    | RustCallerTargetKind::Test
                    | RustCallerTargetKind::Bench
            )
        }
        RustCargoDependencyKind::Build => target == RustCallerTargetKind::Build,
    }
}

pub fn normalize_selected_path(base: &Path, path: &Path) -> Option<PathBuf> {
    brokk_bifrost_core::path_utils::normalize_relative_path_from(base, path)
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;

    use super::*;
    use crate::resolution_spike_fixture::M6A_RUST_WORKSPACE_FILES;

    // Contract coverage for existing validation, not a discovered defect.
    #[test]
    fn selected_identity_rejects_non_normalized_path() {
        let path = Path::new("../source.rs");
        assert_eq!(
            validate_selected_identity_path(path).unwrap_err(),
            format!("selected identity path is not normalized: {path:?}")
        );
    }

    // Contract coverage for existing validation, not a discovered defect.
    #[cfg(unix)]
    #[test]
    fn selected_identity_rejects_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"source\xff.rs"));
        assert_eq!(
            validate_selected_identity_path(path).unwrap_err(),
            format!("selected identity path is not UTF-8: {path:?}")
        );
    }

    fn rust_files_below(root: &Path, relative: &Path, files: &mut Vec<PathBuf>) {
        let mut pending = vec![root.join(relative)];
        while let Some(path) = pending.pop() {
            let Ok(metadata) = path.symlink_metadata() else {
                continue;
            };
            if metadata.is_file() {
                if path.extension().is_some_and(|extension| extension == "rs") {
                    files.push(
                        path.strip_prefix(root)
                            .expect("operator corpus stays below the workspace root")
                            .to_path_buf(),
                    );
                }
                continue;
            }
            if !metadata.is_dir() {
                continue;
            }
            let mut children = std::fs::read_dir(&path)
                .expect("read operator corpus directory")
                .map(|entry| entry.expect("read operator corpus entry").path())
                .collect::<Vec<_>>();
            children.sort();
            pending.extend(children.into_iter().rev());
        }
    }

    fn source_mount_from_tree(
        root: &Path,
        relative_path: PathBuf,
        source: &str,
        tree: &tree_sitter::Tree,
    ) -> RustSelectedSourceMount {
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(
            root.to_path_buf(),
            relative_path.clone(),
        );
        let parsed = crate::declarations::parse_rust_file_with(
            &crate::crate_naming::RustCrateNamingCaches::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            ),
            &file,
            source,
            tree,
        );
        RustSelectedSourceMount {
            relative_path,
            content_oid: Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                .expect("hash selected source"),
            facts: parsed.rust_usage_facts,
            resolution_facts: parsed.resolution_facts,
        }
    }

    fn current_bifrost_package_inputs()
    -> (Vec<RustSelectedSourceMount>, Vec<RustSelectedManifestMount>) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("canonical Bifrost workspace root");
        let manifest_source =
            std::fs::read_to_string(root.join("Cargo.toml")).expect("read Bifrost root manifest");
        let manifest = RustSelectedManifestMount::from_source("Cargo.toml", &manifest_source)
            .expect("parse Bifrost root manifest");
        let mut paths = Vec::new();
        for directory in ["src", "tests", "test-support", "examples", "benches"] {
            rust_files_below(&root, Path::new(directory), &mut paths);
        }
        if root.join("build.rs").is_file() {
            paths.push(PathBuf::from("build.rs"));
        }
        paths.retain(|path| !path.starts_with(Path::new("tests/fixtures")));
        paths.sort();
        paths.dedup();

        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("configure Rust parser");
        let sources = paths
            .into_iter()
            .map(|relative_path| {
                let source = std::fs::read_to_string(root.join(&relative_path))
                    .unwrap_or_else(|error| panic!("read {relative_path:?}: {error}"));
                let tree = parser
                    .parse(&source, None)
                    .unwrap_or_else(|| panic!("parse {relative_path:?}"));
                source_mount_from_tree(&root, relative_path, &source, &tree)
            })
            .collect();
        (sources, vec![manifest])
    }

    #[test]
    #[hardwon(
        "#12830: a failed enclosing manifest acquisition must not select the detached default edition"
    )]
    fn detached_edition_missing_acquisition_remains_unknown() {
        let unavailable = BTreeMap::from([(
            PathBuf::from("Cargo.toml"),
            "retained manifest source is missing".to_owned(),
        )]);
        let error = rust_detached_edition(
            Path::new("nested/detached.rs"),
            &BTreeMap::new(),
            &unavailable,
            &mut |_| true,
        )
        .unwrap_err();
        assert!(
            error.contains("retained manifest source is missing"),
            "{error}"
        );
        // A successfully acquired nearer package establishes its own edition;
        // failure outside that package must not change the explicit choice.
        let manifests = BTreeMap::from([(
            PathBuf::from("nested/Cargo.toml"),
            RustSelectedManifestMount::from_source(
                "nested/Cargo.toml",
                "[package]\nname='nested'\nedition='2018'\n",
            )
            .unwrap(),
        )]);
        assert!(matches!(
            rust_detached_edition(
                Path::new("nested/detached.rs"),
                &manifests,
                &unavailable,
                &mut |_| true,
            )
            .unwrap(),
            RustSelectedBuildOutcome::Ready(RustCargoEdition::Rust2018)
        ));
    }

    #[test]
    #[hardwon(
        "#12830: inherited detached edition skipped a failed intermediate workspace acquisition"
    )]
    fn detached_inherited_edition_stops_at_failed_workspace_acquisition() {
        let mut manifests: BTreeMap<_, _> = [
            (
                "outer/Cargo.toml",
                "[workspace]\n[workspace.package]\nedition='2021'\n",
            ),
            (
                "outer/middle/package/Cargo.toml",
                "[package]\nname='member'\nedition.workspace=true\n",
            ),
        ]
        .into_iter()
        .map(|(path, source)| {
            (
                PathBuf::from(path),
                RustSelectedManifestMount::from_source(path, source).unwrap(),
            )
        })
        .collect();
        let source = Path::new("outer/middle/package/detached.rs");
        let mut unavailable = BTreeMap::from([(
            PathBuf::from("Cargo.toml"),
            "unavailable beyond governing workspace".to_owned(),
        )]);
        // Do not inspect acquisitions beyond the successfully selected root.
        assert!(matches!(
            rust_detached_edition(source, &manifests, &unavailable, &mut |_| true).unwrap(),
            RustSelectedBuildOutcome::Ready(RustCargoEdition::Rust2021)
        ));
        unavailable.insert(
            Path::new("outer/middle").join("Cargo.toml"),
            "retained manifest source is missing".to_owned(),
        );
        let error =
            rust_detached_edition(source, &manifests, &unavailable, &mut |_| true).unwrap_err();
        assert_eq!(
            error,
            "detached Rust edition unavailable at \"outer/middle/Cargo.toml\": retained manifest source is missing"
        );

        // Explicit sibling workspaces bypass unavailable ancestors entirely.
        manifests.insert(
            PathBuf::from("outer/middle/package/Cargo.toml"),
            RustSelectedManifestMount::from_source(
                "outer/middle/package/Cargo.toml",
                "[package]\nname='member'\nedition.workspace=true\nworkspace='../workspace'\n",
            )
            .unwrap(),
        );
        let explicit_manifest = Path::new("outer/middle/workspace").join("Cargo.toml");
        manifests.insert(
            explicit_manifest.clone(),
            RustSelectedManifestMount::from_source(
                &explicit_manifest,
                "[workspace]\n[workspace.package]\nedition='2024'\n",
            )
            .unwrap(),
        );
        assert!(matches!(
            rust_detached_edition(source, &manifests, &unavailable, &mut |_| true).unwrap(),
            RustSelectedBuildOutcome::Ready(RustCargoEdition::Rust2024)
        ));

        // The explicitly named workspace's own acquisition remains required.
        manifests.remove(&explicit_manifest).unwrap();
        unavailable.insert(
            explicit_manifest,
            "explicit workspace source is missing".to_owned(),
        );
        let error =
            rust_detached_edition(source, &manifests, &unavailable, &mut |_| true).unwrap_err();
        // The diagnostic names the manifest in its workspace-relative spelling,
        // not the platform separators that joining and normalization produced.
        assert_eq!(
            error,
            "detached Rust edition unavailable at \"outer/middle/workspace/Cargo.toml\": explicit workspace source is missing"
        );
    }

    #[test]
    #[hardwon("#2767: declaration visibility must use the exact declaring module and crate")]
    fn declaration_visibility_uses_exact_declaring_module_and_crate() {
        let declaring = ["outer".to_string(), "inner".to_string()];
        let descendant = ["outer".to_string(), "inner".to_string(), "leaf".to_string()];
        let sibling = ["outer".to_string(), "other".to_string()];
        let parent = ["outer".to_string()];
        let outside = ["other".to_string()];
        let foreign = ["outer".to_string(), "inner".to_string(), "leaf".to_string()];

        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::Private,
            true,
            &declaring,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::Private,
            true,
            &descendant,
            &declaring,
        ));
        assert!(!rust_declaration_visibility_reaches(
            &RustVisibility::Private,
            true,
            &sibling,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::Crate,
            true,
            &sibling,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::SuperModule,
            true,
            &parent,
            &declaring,
        ));
        assert!(!rust_declaration_visibility_reaches(
            &RustVisibility::SuperModule,
            true,
            &outside,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::InPath(vec!["crate".into(), "outer".into()]),
            true,
            &descendant,
            &declaring,
        ));
        assert!(!rust_declaration_visibility_reaches(
            &RustVisibility::Private,
            false,
            &foreign,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::SelfModule,
            true,
            &descendant,
            &declaring,
        ));
        assert!(!rust_declaration_visibility_reaches(
            &RustVisibility::Private,
            true,
            &sibling,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::SuperModule,
            true,
            &sibling,
            &declaring,
        ));
        assert!(rust_declaration_visibility_reaches(
            &RustVisibility::InPath(vec!["crate".into(), "outer".into()]),
            true,
            &descendant,
            &declaring,
        ));
        assert!(!rust_declaration_visibility_reaches(
            &RustVisibility::Crate,
            false,
            &foreign,
            &declaring,
        ));
    }

    fn fixture_inputs() -> (Vec<RustSelectedSourceMount>, Vec<RustSelectedManifestMount>) {
        inputs_from_files(M6A_RUST_WORKSPACE_FILES)
    }

    fn inputs_from_files(
        files: &[(&str, &str)],
    ) -> (Vec<RustSelectedSourceMount>, Vec<RustSelectedManifestMount>) {
        // Absolute on every OS, as ProjectFile requires; nothing reads it.
        let root = std::env::temp_dir().join("selected-context-does-not-touch-disk");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("configure Rust parser");
        let mut sources = Vec::new();
        let mut manifests = Vec::new();
        for (path, source) in files {
            if path.ends_with("Cargo.toml") {
                manifests.push(
                    RustSelectedManifestMount::from_source(*path, source)
                        .expect("parse selected manifest facts"),
                );
                continue;
            }
            let tree = parser
                .parse(source, None)
                .expect("parse selected Rust source");
            sources.push(source_mount_from_tree(
                &root,
                PathBuf::from(path),
                source,
                &tree,
            ));
        }
        (sources, manifests)
    }

    fn topology_sources(
        sources: Vec<RustSelectedSourceMount>,
    ) -> Vec<RustSelectedTopologySourceMount> {
        sources
            .into_iter()
            .map(|source| RustSelectedTopologySourceMount {
                relative_path: source.relative_path,
                content_oid: source.content_oid,
                facts: source.facts,
            })
            .collect()
    }

    fn same_crate_profile() -> RustCallerTargetProfile {
        RustCallerTargetProfile {
            manifest_path: PathBuf::from("app/Cargo.toml"),
            target_kind: RustCallerTargetKind::Library,
            target_root: PathBuf::from("src/lib.rs"),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            cfg_atoms: BTreeSet::new(),
            features: BTreeSet::new(),
            test: false,
        }
    }

    #[test]
    #[hardwon("754457cd8054: detached cfg predicates must match compiled host values")]
    fn detached_cfg_target_values_follow_the_compiled_host() {
        use brokk_bifrost_core::analyzer::rust_facts::RustCfgInstruction;
        let profile = default_workspace_profile(
            Path::new(""),
            RustCallerTargetKind::Detached,
            PathBuf::from("scratch.rs"),
            true,
        );
        for (key, value) in [
            ("target_os", std::env::consts::OS),
            ("target_arch", std::env::consts::ARCH),
            ("target_family", std::env::consts::FAMILY),
        ] {
            let condition = RustCfgCondition::Expression(
                vec![RustCfgInstruction::KeyValue {
                    key: key.to_string(),
                    value: value.to_string(),
                }]
                .into_boxed_slice(),
            );
            assert_eq!(
                profile.activation(&condition),
                RustSelectedActivation::Active
            );
            let condition = RustCfgCondition::Expression(
                vec![RustCfgInstruction::KeyValue {
                    key: key.to_string(),
                    value: "nonexistent-target-value".to_string(),
                }]
                .into_boxed_slice(),
            );
            assert_eq!(
                profile.activation(&condition),
                RustSelectedActivation::Inactive
            );
        }
        assert_eq!(
            profile.activation(&RustCfgCondition::Atom("unix".into())),
            if cfg!(unix) {
                RustSelectedActivation::Active
            } else {
                RustSelectedActivation::Inactive
            }
        );
        assert_eq!(
            profile.activation(&RustCfgCondition::Atom("windows".into())),
            if cfg!(windows) {
                RustSelectedActivation::Active
            } else {
                RustSelectedActivation::Inactive
            }
        );
    }

    #[test]
    fn selected_workspace_profiles_normalize_library_paths_and_retain_escape_gaps() {
        let (sources, manifests) = inputs_from_files(&[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\npath = \"./src/../src/lib.rs\"\n",
            ),
            ("src/lib.rs", "pub fn library() {}\n"),
        ]);
        let inventory = rust_selected_workspace_profiles(&topology_sources(sources), &manifests)
            .expect("normalize a contained library target path");
        assert!(inventory.target_inventory_complete);
        assert_eq!(inventory.profiles.len(), 2);
        assert!(
            inventory
                .profiles
                .iter()
                .all(|profile| profile.target_root == Path::new("src/lib.rs"))
        );

        let (sources, manifests) = inputs_from_files(&[
            (
                "app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\npath = \"../shared/src/lib.rs\"\n",
            ),
            ("shared/src/lib.rs", "pub fn shared() {}\n"),
        ]);
        let inventory = rust_selected_workspace_profiles(&topology_sources(sources), &manifests)
            .expect("retain an escaping library target boundary");
        assert!(!inventory.target_inventory_complete);
        assert!(inventory.profiles.is_empty());
    }

    #[test]
    #[hardwon(
        "#10042: a target root missing from the selected sources was dropped while the inventory stayed complete"
    )]
    fn missing_targets_and_invalid_workspace_entries_close_target_inventory() {
        for (label, manifest, expected_reason) in [
            (
                "explicit library",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[lib]\npath='src/missing.rs'\n",
                "target path src/missing.rs",
            ),
            (
                "explicit binary",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[[bin]]\nname='other'\npath='src/missing.rs'\n",
                "target path src/missing.rs",
            ),
            (
                "build script",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\nbuild='missing.rs'\n",
                "target path missing.rs",
            ),
            (
                "invalid member entry",
                "[workspace]\nmembers=['app', 3]\n[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
                "workspace.members[1]",
            ),
            (
                "invalid exclude entry",
                "[workspace]\nexclude=[3]\n[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
                "workspace.exclude[0]",
            ),
            (
                "missing literal member",
                "[workspace]\nmembers=['missing']\n[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
                "workspace.members missing",
            ),
            (
                "missing implicit member",
                "[workspace]\n[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[target.'cfg(unix)'.build-dependencies]\nmissing={path='missing'}\n",
                "path dependency missing",
            ),
            (
                "unresolved workspace pointer",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\nworkspace='missing'\n",
                "package.workspace missing",
            ),
            (
                "unmatched member glob",
                "[workspace]\nmembers=['missing-*']\n[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
                "workspace.members missing-*",
            ),
            (
                "invalid member glob",
                "[workspace]\nmembers=['[']\n[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
                "workspace.members[0]",
            ),
            // Unreadable target settings used to close the inventory without
            // naming any reason.
            (
                "non-boolean automatic target flag",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\nautobins='yes'\n",
                "package.autobins is not a boolean",
            ),
            (
                "non-string library path",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n[lib]\npath=3\n",
                "lib.path must be a string",
            ),
        ] {
            let (sources, manifests) =
                inputs_from_files(&[("Cargo.toml", manifest), ("src/main.rs", "fn main() {}")]);
            let inventory =
                rust_selected_workspace_profiles(&topology_sources(sources), &manifests).unwrap();
            assert!(
                !inventory.target_inventory_complete,
                "{label}: {inventory:?}"
            );
            assert!(inventory.incomplete_reasons.iter().any(|reason| reason.contains("Cargo.toml") && reason.contains(expected_reason)), "{label}: {inventory:?}");
            let targets = crate_inventory::rust_crate_targets(
                [(PathBuf::from("src/main.rs"), Oid::zero())],
                manifests,
                &RustCargoConfiguration::default(),
            )
            .unwrap();
            assert!(
                targets.iter().any(|target| !target.inventory_complete),
                "{label}: {targets:?}"
            );
        }
        let (sources, manifests) = inputs_from_files(&[
            (
                "Cargo.toml",
                "[package]\nname='app'\nversion='0.1.0'\nedition='2024'\n",
            ),
            ("src/main.rs", "fn main() {}"),
        ]);
        let inventory =
            rust_selected_workspace_profiles(&topology_sources(sources), &manifests).unwrap();
        assert!(
            inventory.target_inventory_complete,
            "missing optional src/lib.rs: {inventory:?}"
        );
    }

    #[test]
    fn selected_workspace_profile_progress_stops_atomically_and_retries_exactly() {
        const FILES: &[(&str, &str)] = &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", "pub fn library() {}\n"),
            ("src/main.rs", "fn main() {}\n"),
            ("tests/service.rs", "#[test]\nfn service() {}\n"),
        ];
        let (sources, manifests) = inputs_from_files(FILES);
        let topology_sources = topology_sources(sources);
        let mut work = 0_usize;
        let RustSelectedBuildOutcome::Ready(expected) =
            rust_selected_workspace_profiles_with_progress(
                &topology_sources,
                &manifests,
                &mut |_| {
                    work += 1;
                    true
                },
            )
            .expect("measure selected workspace profile enumeration")
        else {
            panic!("an always-live measured profile enumeration must complete")
        };
        assert!(work > 1);

        let mut remaining = work - 1;
        let stopped = rust_selected_workspace_profiles_with_progress(
            &topology_sources,
            &manifests,
            &mut |_| {
                if remaining == 0 {
                    false
                } else {
                    remaining -= 1;
                    true
                }
            },
        )
        .expect("stop one unit before workspace profile completion");
        assert_eq!(stopped, RustSelectedBuildOutcome::Stopped);

        assert_eq!(
            rust_selected_workspace_profiles(&topology_sources, &manifests)
                .expect("retry selected workspace profile enumeration"),
            expected,
        );
    }

    #[test]
    #[hardwon("#5172: undecidable operands overrode decisive cfg conjunctions and disjunctions")]
    fn detached_cfg_defaults_prove_refute_and_preserve_unknown_atoms() {
        let profile = default_workspace_profile(
            Path::new(""),
            RustCallerTargetKind::Detached,
            PathBuf::from("scratch.rs"),
            true,
        );
        for (predicate, expected) in [
            ("test", RustSelectedActivation::Active),
            ("not(test)", RustSelectedActivation::Inactive),
            ("feature = \"x\"", RustSelectedActivation::Unknown),
            ("custom_atom", RustSelectedActivation::Unknown),
            (
                "all(test, debug_assertions)",
                RustSelectedActivation::Active,
            ),
            (
                "any(not(test), not(debug_assertions))",
                RustSelectedActivation::Inactive,
            ),
            (
                "all(not(test), custom_atom)",
                RustSelectedActivation::Inactive,
            ),
            ("any(test, custom_atom)", RustSelectedActivation::Active),
        ] {
            let source = format!("#[cfg({predicate})] fn gated() {{}}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            let item = crate::syntax::unwrap_attributes(tree.root_node().named_child(0).unwrap());
            let condition = crate::lexical_scope::rust_cfg_condition(item, &source);
            assert_eq!(
                profile.activation(&condition),
                expected,
                "{predicate}: {condition:?}"
            );
        }
    }

    #[test]
    fn default_target_profiles_keep_unconfigured_cfg_atoms_unknown() {
        let normal = same_crate_profile();
        assert_eq!(
            normal.activation(&RustCfgCondition::Atom("test".to_string())),
            RustSelectedActivation::Active,
        );
        assert_eq!(
            normal.activation(&RustCfgCondition::NotAtom("test".to_string())),
            RustSelectedActivation::Inactive,
        );
        for condition in [
            RustCfgCondition::Atom("feature = \"left\"".to_string()),
            RustCfgCondition::NotAtom("feature = \"left\"".to_string()),
            RustCfgCondition::Atom("all(unix, feature = \"left\")".to_string()),
            RustCfgCondition::Atom("any(test, feature = \"left\")".to_string()),
        ] {
            assert_eq!(
                normal.activation(&condition),
                RustSelectedActivation::Unknown,
                "unconfigured condition {condition:?}",
            );
        }
    }

    #[test]
    #[hardwon(
        "3dc93c95f31f: quicksilver round 3 on brokk-bifrost-rust: leading dot excludes missed workspace directories"
    )]
    fn workspace_excludes_normalize_leading_current_directory() {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[workspace]\nexclude = [\"./vendor\"]\n",
        )
        .unwrap();
        for path in ["vendor", "vendor/nested"] {
            assert!(
                !cargo_workspace_claims_package(Path::new(""), &manifest.facts, Path::new(path)),
                "{path}"
            );
        }
        assert!(cargo_workspace_claims_package(
            Path::new(""),
            &manifest.facts,
            Path::new("vendor-other")
        ));
    }

    #[test]
    #[hardwon("#6846: Cargo workspace excludes are literal paths, not globs")]
    fn workspace_excludes_match_literal_directories() {
        for (excluded, path, claimed) in [
            ("pkg?", "pkg\u{e9}", true),
            ("pkg?", "pkgx", true),
            ("pkg?", "pkg?", false),
            ("pkg*", "pkg\u{e9}", true),
            ("pkg*", "pkg*", false),
            ("vendor/*", "vendor/app", true),
            ("vendor/*", "vendor/*/app", false),
            ("./vendor", "vendor/app", false),
            ("vendor", "vendor-other", true),
        ] {
            let manifest = RustSelectedManifestMount::from_source(
                "Cargo.toml",
                &format!("[workspace]\nexclude = [{excluded:?}]\n"),
            )
            .unwrap();
            assert_eq!(
                cargo_workspace_claims_package(Path::new(""), &manifest.facts, Path::new(path)),
                claimed,
                "exclude={excluded:?}, path={path:?}"
            );
        }
    }

    #[test]
    fn excluded_directories_leave_the_enclosing_cargo_workspace() {
        let manifest = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            concat!(
                "[workspace]\n",
                "members = [\"crates/app\"]\n",
                "exclude = [\".claude/worktrees\", \"vendor\"]\n",
                "[workspace.package]\n",
                "edition = \"2024\"\n",
            ),
        )
        .expect("parse workspace manifest facts");
        let workspace = Path::new("");
        for claimed in ["crates/app", "crates/app/nested", "tools"] {
            assert!(
                cargo_workspace_claims_package(workspace, &manifest.facts, Path::new(claimed)),
                "{claimed}"
            );
        }
        for excluded in [
            "vendor/app",
            "vendor/app/nested",
            ".claude/worktrees/lane",
            ".claude/worktrees/lane/crates/app",
        ] {
            assert!(
                !cargo_workspace_claims_package(workspace, &manifest.facts, Path::new(excluded)),
                "{excluded}"
            );
        }
    }

    #[test]
    #[hardwon("#4460: an excluded manifest disabled valid workspace Cargo topology")]
    fn an_excluded_package_manifest_does_not_poison_workspace_profiles() {
        const FILES: &[(&str, &str)] = &[
            (
                "Cargo.toml",
                concat!(
                    "[workspace]\n",
                    "members = [\"crates/app\"]\n",
                    "exclude = [\"vendor\"]\n",
                    "[workspace.package]\n",
                    "edition = \"2024\"\n",
                ),
            ),
            (
                "crates/app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
            ),
            ("crates/app/src/lib.rs", "pub fn member() {}\n"),
            (
                "vendor/app/Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
            ),
            ("vendor/app/src/lib.rs", "pub fn vendored() {}\n"),
        ];
        let (sources, manifests) = inputs_from_files(FILES);
        let inventory = rust_selected_workspace_profiles(&topology_sources(sources), &manifests)
            .expect("an excluded package is outside this workspace's target inventory");
        assert!(
            inventory.target_inventory_complete,
            "the excluded package cannot make valid workspace targets incomplete: {inventory:#?}"
        );
        assert!(
            inventory.profiles.iter().all(|profile| {
                profile.manifest_path == Path::new("crates/app/Cargo.toml")
                    && profile.target_root == Path::new("src/lib.rs")
            }),
            "{inventory:#?}"
        );
        assert!(
            inventory.profiles.iter().any(|profile| {
                profile.manifest_path == Path::new("crates/app/Cargo.toml")
                    && profile.target_kind == RustCallerTargetKind::Library
            }),
            "the selected workspace member retains its Cargo profile: {inventory:#?}"
        );
        assert!(
            inventory
                .profiles
                .iter()
                .all(|profile| { profile.manifest_path != Path::new("vendor/app/Cargo.toml") }),
            "excluded package must not inherit the workspace's edition: {inventory:#?}"
        );
    }

    #[test]
    fn selected_workspace_profiles_cover_default_cargo_target_layouts() {
        const FILES: &[(&str, &str)] = &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", "pub fn library() {}\n"),
            ("src/main.rs", "fn main() {}\n"),
            ("src/bin/tool.rs", "fn main() {}\n"),
            ("examples/demo.rs", "fn main() {}\n"),
            ("tests/service.rs", "#[test]\nfn service() {}\n"),
            ("benches/throughput.rs", "fn throughput() {}\n"),
            ("build.rs", "fn main() {}\n"),
        ];
        let (sources, manifests) = inputs_from_files(FILES);
        let inventory = rust_selected_workspace_profiles(&topology_sources(sources), &manifests)
            .expect("enumerate default Cargo targets");

        assert!(inventory.target_inventory_complete);
        let targets = inventory
            .profiles
            .iter()
            .map(|profile| {
                (
                    profile.target_kind,
                    profile.target_root.as_path(),
                    profile.test,
                )
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            targets,
            BTreeSet::from([
                (
                    RustCallerTargetKind::Library,
                    Path::new("src/lib.rs"),
                    false
                ),
                (RustCallerTargetKind::Library, Path::new("src/lib.rs"), true),
                (
                    RustCallerTargetKind::Binary,
                    Path::new("src/main.rs"),
                    false
                ),
                (RustCallerTargetKind::Binary, Path::new("src/main.rs"), true),
                (
                    RustCallerTargetKind::Binary,
                    Path::new("src/bin/tool.rs"),
                    false
                ),
                (
                    RustCallerTargetKind::Binary,
                    Path::new("src/bin/tool.rs"),
                    true
                ),
                (
                    RustCallerTargetKind::Example,
                    Path::new("examples/demo.rs"),
                    false
                ),
                (
                    RustCallerTargetKind::Example,
                    Path::new("examples/demo.rs"),
                    true
                ),
                (
                    RustCallerTargetKind::Test,
                    Path::new("tests/service.rs"),
                    true
                ),
                (
                    RustCallerTargetKind::Bench,
                    Path::new("benches/throughput.rs"),
                    true
                ),
                (RustCallerTargetKind::Build, Path::new("build.rs"), false),
            ])
        );

        let (sources, manifests) = inputs_from_files(&[
            (
                "Cargo.toml",
                concat!(
                    "[package]\n",
                    "name = \"app\"\n",
                    "version = \"0.1.0\"\n",
                    "edition = \"2024\"\n",
                    "autobins = false\n",
                    "autoexamples = false\n",
                    "autotests = false\n",
                    "autobenches = false\n",
                    "build = false\n",
                    "\n",
                    "[[test]]\n",
                    "name = \"service\"\n",
                ),
            ),
            ("src/lib.rs", "pub fn library() {}\n"),
            ("src/main.rs", "fn main() {}\n"),
            ("examples/demo.rs", "fn main() {}\n"),
            ("tests/service.rs", "#[test]\nfn service() {}\n"),
            ("benches/throughput.rs", "fn throughput() {}\n"),
            ("build.rs", "fn main() {}\n"),
        ]);
        let inventory = rust_selected_workspace_profiles(&topology_sources(sources), &manifests)
            .expect("honor disabled automatic targets and build scripts");
        assert!(inventory.target_inventory_complete);
        assert_eq!(inventory.profiles.len(), 3);
        assert_eq!(
            inventory
                .profiles
                .iter()
                .map(|profile| (
                    profile.target_kind,
                    profile.target_root.as_path(),
                    profile.test,
                ))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                (
                    RustCallerTargetKind::Library,
                    Path::new("src/lib.rs"),
                    false,
                ),
                (RustCallerTargetKind::Library, Path::new("src/lib.rs"), true),
                (
                    RustCallerTargetKind::Test,
                    Path::new("tests/service.rs"),
                    true,
                ),
            ])
        );

        let explicit = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\n",
        )
        .expect("parse explicit binary target");
        assert!(
            explicit
                .facts
                .package
                .expect("package facts")
                .target_configuration_gaps
                .is_empty()
        );

        let disabled = RustSelectedManifestMount::from_source(
            "Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nautolib = false\n",
        )
        .expect("parse disabled automatic library target");
        let disabled_package = disabled.facts.package.as_ref().expect("package facts");
        assert!(!cargo_library_target_enabled(disabled_package));
    }

    #[test]
    fn selected_workspace_profiles_cover_bifrost_shaped_manifest() {
        const FILES: &[(&str, &str)] = &[
            (
                "Cargo.toml",
                concat!(
                    "[package]\n",
                    "name = \"app\"\n",
                    "version = \"0.1.0\"\n",
                    "edition = \"2024\"\n",
                    "build = \"tools/build.rs\"\n",
                    "\n",
                    "[features]\n",
                    "default = []\n",
                    "optional-api = []\n",
                    "\n",
                    "[lib]\n",
                    "name = \"app_core\"\n",
                    "crate-type = [\"rlib\", \"cdylib\"]\n",
                    "\n",
                    "[[bin]]\n",
                    "name = \"manual\"\n",
                    "path = \"tools/manual.rs\"\n",
                    "test = false\n",
                    "\n",
                    "[[example]]\n",
                    "name = \"listed\"\n",
                    "\n",
                    "[[test]]\n",
                    "name = \"listed\"\n",
                    "\n",
                    "[[bench]]\n",
                    "name = \"listed\"\n",
                ),
            ),
            ("src/lib.rs", "pub fn library() {}\n"),
            ("src/bin/automatic.rs", "fn main() {}\n"),
            ("tools/manual.rs", "fn main() {}\n"),
            ("tools/build.rs", "fn main() {}\n"),
            ("examples/listed/main.rs", "fn main() {}\n"),
            ("examples/automatic/main.rs", "fn main() {}\n"),
            ("tests/listed/main.rs", "#[test]\nfn listed() {}\n"),
            ("tests/automatic/main.rs", "#[test]\nfn automatic() {}\n"),
            ("benches/listed/main.rs", "fn listed() {}\n"),
            ("benches/automatic/main.rs", "fn automatic() {}\n"),
        ];
        let (sources, manifests) = inputs_from_files(FILES);
        let inventory =
            rust_selected_workspace_profiles(&topology_sources(sources.clone()), &manifests)
                .expect("enumerate a Bifrost-shaped Cargo manifest");

        assert!(inventory.target_inventory_complete);
        let targets = inventory
            .profiles
            .iter()
            .map(|profile| {
                (
                    profile.target_kind,
                    profile.target_root.as_path(),
                    profile.test,
                )
            })
            .collect::<BTreeSet<_>>();
        for expected in [
            (
                RustCallerTargetKind::Library,
                Path::new("src/lib.rs"),
                false,
            ),
            (RustCallerTargetKind::Library, Path::new("src/lib.rs"), true),
            (
                RustCallerTargetKind::Binary,
                Path::new("tools/manual.rs"),
                false,
            ),
            (
                RustCallerTargetKind::Binary,
                Path::new("src/bin/automatic.rs"),
                true,
            ),
            (
                RustCallerTargetKind::Example,
                Path::new("examples/listed/main.rs"),
                false,
            ),
            (
                RustCallerTargetKind::Example,
                Path::new("examples/automatic/main.rs"),
                true,
            ),
            (
                RustCallerTargetKind::Test,
                Path::new("tests/listed/main.rs"),
                true,
            ),
            (
                RustCallerTargetKind::Test,
                Path::new("tests/automatic/main.rs"),
                true,
            ),
            (
                RustCallerTargetKind::Bench,
                Path::new("benches/listed/main.rs"),
                true,
            ),
            (
                RustCallerTargetKind::Bench,
                Path::new("benches/automatic/main.rs"),
                true,
            ),
            (
                RustCallerTargetKind::Build,
                Path::new("tools/build.rs"),
                false,
            ),
        ] {
            assert!(
                targets.contains(&expected),
                "missing target profile {expected:?}"
            );
        }
        assert!(
            !targets.contains(&(
                RustCallerTargetKind::Binary,
                Path::new("tools/manual.rs"),
                true,
            )),
            "an explicit binary with test = false has no test profile"
        );
    }

    #[test]
    #[ignore = "operator-only real Bifrost target inventory proof"]
    fn current_bifrost_package_target_inventory_matches_cargo() {
        let (sources, manifests) = current_bifrost_package_inputs();
        let prepared = prepare_rust_selected_topology_input(
            topology_sources(sources.clone()),
            manifests.clone(),
        )
        .expect("prepare the current Bifrost package topology");
        let inventory = rust_selected_workspace_profiles_from_prepared(&prepared)
            .expect("enumerate the current Bifrost package targets");
        assert!(inventory.target_inventory_complete);

        let roots_by_kind = inventory
            .profiles
            .iter()
            .map(|profile| (profile.target_kind, profile.target_root.clone()))
            .collect::<BTreeSet<_>>();
        let binary_count = roots_by_kind
            .iter()
            .filter(|(kind, _)| *kind == RustCallerTargetKind::Binary)
            .count();
        let integration_test_count = roots_by_kind
            .iter()
            .filter(|(kind, _)| *kind == RustCallerTargetKind::Test)
            .count();
        let test_profile_count = inventory
            .profiles
            .iter()
            .filter(|profile| profile.test)
            .count();
        assert_eq!(binary_count, 7, "current Cargo metadata binary targets");
        assert_eq!(
            integration_test_count, 24,
            "current Cargo metadata integration-test targets",
        );
        assert!(inventory.profiles.iter().any(|profile| {
            profile.target_kind == RustCallerTargetKind::Library && profile.test
        }));

        eprintln!(
            "current Bifrost selected target inventory: complete={}, binaries={binary_count}, integration_tests={integration_test_count}, test_profiles={test_profile_count}",
            inventory.target_inventory_complete,
        );
    }

    #[test]
    #[hardwon("792ad0e50bce: an explicit Rust 2015 binary suppressed the implicit library target")]
    fn inherited_rust_2015_explicit_target_keeps_implicit_library_everywhere() {
        let (sources, manifests) = inputs_from_files(&[
            (
                "Cargo.toml",
                concat!(
                    "[workspace]\n",
                    "members = [\"app\", \"member\"]\n",
                    "\n",
                    "[workspace.package]\n",
                    "edition = \"2015\"\n",
                ),
            ),
            (
                "app/Cargo.toml",
                concat!(
                    "[package]\n",
                    "name = \"app\"\n",
                    "version = \"0.1.0\"\n",
                    "edition.workspace = true\n",
                    "\n",
                    "[lib]\n",
                    "\n",
                    "[dependencies]\n",
                    "member = { path = \"../member\" }\n",
                ),
            ),
            (
                "member/Cargo.toml",
                concat!(
                    "[package]\n",
                    "name = \"member\"\n",
                    "version = \"0.1.0\"\n",
                    "edition.workspace = true\n",
                    "\n",
                    "[[bin]]\n",
                    "name = \"member-tool\"\n",
                    "path = \"src/main.rs\"\n",
                ),
            ),
            ("app/src/lib.rs", "pub fn app() {}\n"),
            ("member/src/lib.rs", "pub fn member_library() {}\n"),
            ("member/src/main.rs", "fn main() {}\n"),
        ]);
        let topology_sources = topology_sources(sources.clone());
        let inventory = rust_selected_workspace_profiles(&topology_sources, &manifests)
            .expect("resolve the inherited Rust 2015 edition");
        assert!(inventory.target_inventory_complete);
        assert!(inventory.profiles.iter().any(|profile| {
            profile.manifest_path == Path::new("member/Cargo.toml")
                && profile.target_kind == RustCallerTargetKind::Binary
        }));
        assert!(
            inventory.profiles.iter().any(|profile| {
                profile.manifest_path == Path::new("member/Cargo.toml")
                    && profile.target_kind == RustCallerTargetKind::Library
            }),
            "the member's src/lib.rs is its library whatever else the manifest declares"
        );
    }

    #[test]
    fn selected_workspace_profiles_preserve_cargo_paths_across_nested_manifests() {
        const FILES: &[(&str, &str)] = &[
            (
                "Cargo.toml",
                "[package]\nname = \"outer\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", "pub fn outer() {}\n"),
            (
                "examples/member/Cargo.toml",
                "[package]\nname = \"member\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("examples/member/src/lib.rs", "pub fn member() {}\n"),
            ("examples/member/main.rs", "fn main() {}\n"),
        ];
        let (sources, manifests) = inputs_from_files(FILES);
        let inventory = rust_selected_workspace_profiles(&topology_sources(sources), &manifests)
            .expect("enumerate Cargo path targets across a nested manifest");

        assert!(inventory.target_inventory_complete);
        assert_eq!(
            inventory
                .profiles
                .iter()
                .map(|profile| (
                    profile.manifest_path.as_path(),
                    profile.target_kind,
                    profile.target_root.as_path(),
                    profile.test,
                ))
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                (
                    Path::new("Cargo.toml"),
                    RustCallerTargetKind::Example,
                    Path::new("examples/member/main.rs"),
                    false,
                ),
                (
                    Path::new("Cargo.toml"),
                    RustCallerTargetKind::Example,
                    Path::new("examples/member/main.rs"),
                    true,
                ),
                (
                    Path::new("Cargo.toml"),
                    RustCallerTargetKind::Library,
                    Path::new("src/lib.rs"),
                    false,
                ),
                (
                    Path::new("Cargo.toml"),
                    RustCallerTargetKind::Library,
                    Path::new("src/lib.rs"),
                    true,
                ),
                (
                    Path::new("examples/member/Cargo.toml"),
                    RustCallerTargetKind::Library,
                    Path::new("src/lib.rs"),
                    false,
                ),
                (
                    Path::new("examples/member/Cargo.toml"),
                    RustCallerTargetKind::Library,
                    Path::new("src/lib.rs"),
                    true,
                ),
            ]),
        );
    }

    #[test]
    fn every_selected_manifest_must_use_the_current_fact_version() {
        let (sources, mut manifests) = fixture_inputs();
        let stale = manifests
            .iter_mut()
            .find(|manifest| manifest.relative_path == Path::new("engine/Cargo.toml"))
            .expect("engine manifest mount");
        stale.facts.version = RUST_CARGO_MANIFEST_FACT_VERSION - 1;

        let error = prepare_rust_selected_topology_input(topology_sources(sources), manifests)
            .err()
            .expect("stale dependency manifest facts must fail input preparation");
        assert!(error.contains("engine/Cargo.toml"), "{error}");
    }
}

#[cfg(test)]
mod inferred_layout_policy_tests {
    use super::*;

    fn policy(text: &str, workspace: Option<&str>) -> RustPackageInferredLayoutPolicy {
        let path = PathBuf::from("pkg/Cargo.toml");
        let mount = RustSelectedManifestMount::from_source(&path, text).unwrap();
        let mut manifests = BTreeMap::from([(path.clone(), mount)]);
        if let Some(source) = workspace {
            let root = PathBuf::from("Cargo.toml");
            manifests.insert(
                root.clone(),
                RustSelectedManifestMount::from_source(root, source).unwrap(),
            );
        }
        rust_package_inferred_layout_policy(&path, &manifests)
    }

    #[test]
    fn inferred_layout_policy_respects_flags_and_edition() {
        let open = RustPackageInferredLayoutPolicy::default();
        let virtual_policy = policy("[workspace]\n", None);
        assert!(virtual_policy.is_proven_virtual_workspace);
        assert!(!virtual_policy.auto_bins && !virtual_policy.auto_examples);
        assert!(!virtual_policy.auto_tests && !virtual_policy.auto_benches);
        assert_eq!(policy("[workspace]\n[package]\n", None), open);
        assert_eq!(policy("[package]\nname='x'\n", None), open);
        let flags = policy(
            "[package]\nname='x'\nedition='2021'\nautobins=false\nautoexamples=true\n\
             autotests=false\nautobenches=false\n",
            None,
        );
        assert!(
            !flags.auto_bins && flags.auto_examples && !flags.auto_tests && !flags.auto_benches
        );
        assert!(policy("[package]\nname='x'\nautobins='yes'\n", None).auto_bins);
        assert!(
            policy(
                "[package]\nname='x'\nautobins=false\n[[bin]]\nname='bad'\npath=123\n",
                None,
            )
            .auto_bins
        );
        let legacy = "[package]\nname='x'\nedition='2015'\n[[bin]]\nname='x'\n";
        let legacy_policy = policy(legacy, None);
        assert!(!legacy_policy.auto_bins && !legacy_policy.auto_examples);
        assert!(!legacy_policy.auto_tests && !legacy_policy.auto_benches);
        assert_eq!(policy("[package]\nname='x'\nedition='2021'\n", None), open);
        let inherited = "[package]\nname='x'\nedition.workspace=true\n[[bin]]\nname='x'\n";
        assert!(
            !policy(
                inherited,
                Some("[workspace]\nmembers=['pkg']\n[workspace.package]\nedition='2015'\n")
            )
            .auto_bins
        );
        assert_eq!(policy(inherited, None), open);
        assert_eq!(
            rust_package_inferred_layout_policy(Path::new("missing"), &BTreeMap::new()),
            open
        );
    }
}
