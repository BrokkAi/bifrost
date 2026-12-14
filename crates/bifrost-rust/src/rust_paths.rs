//! Rust path, module and declaration identity vocabulary.
//!
//! These types answer where a file sits in its crate and module tree, how a
//! declaration or import identifies its target, and which visibility domain a
//! declaration carries. The store producer, the import-graph provider and the
//! selected native engine all read them, so they live here rather than in the
//! legacy usage module.

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::rust_facts::RustMacroUseForm;
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::retention_budget::RetainedBytes;

use crate::cargo_routes::RustCargoRouteKind;
use crate::graph_support::{RustCargoRouteError, RustFactSource};
use crate::imports::{RustVisibility, resolve_rust_module_segments_with_crate};
use crate::lexical_scope::RustCfgCondition;

/// How a local binding in an importer refers to its target. An underscore import
/// carries the imported target but deliberately introduces no local name. A
/// glob carries no single target name and is lowered to one named edge per
/// export when a referenceable binding is requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustImportEdgeKind {
    Named {
        imported_name: String,
        local_name: String,
    },
    Unnamed {
        imported_name: String,
    },
    Namespace {
        local_name: String,
    },
    Glob,
    Qualified(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct RustImportEdge {
    pub importer: ProjectFile,
    /// Position of the structured import binding in this file. This is the
    /// same ordinal used by candidate-dependency rows.
    pub import_ordinal: u32,
    pub importer_module: ModuleKey,
    pub extent: RustImportExtent,
    /// The exact structured path of the `use` leaf that produced this edge.
    /// Seed consumers use it to identify an import binder without rebuilding
    /// the import graph from every other binding in the file.
    pub source_path: Vec<String>,
    pub target_file: ProjectFile,
    pub target_module: ModuleKey,
    pub kind: RustImportEdgeKind,
    pub propagate_alias: bool,
    pub domain: Domain,
    pub namespace: Option<RustSymbolNamespace>,
    pub provenance: RustRouteProvenance,
    /// The `#[cfg(...)]` predicate the `use` was written under, carried so that
    /// two alternatives of one binding are not read as an ambiguity (#1377).
    pub cfg_condition: RustCfgCondition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RustRouteProvenance {
    Local,
    CurrentLibrary,
    Dependency,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RustSymbolNamespace {
    Type,
    Value,
    Macro,
    Module,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustReferenceNamespace {
    Type,
    Value,
    Macro,
    PathPrefix,
    Any,
}

impl RustSymbolNamespace {
    pub fn of(declaration: &CodeUnit) -> Option<Self> {
        match declaration.kind() {
            brokk_bifrost_core::analyzer::model::CodeUnitType::Class => Some(Self::Type),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Function
            | brokk_bifrost_core::analyzer::model::CodeUnitType::Field => Some(Self::Value),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Macro => Some(Self::Macro),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Module => Some(Self::Module),
            brokk_bifrost_core::analyzer::model::CodeUnitType::FileScope => None,
        }
    }

    pub fn accepts(self, reference: RustReferenceNamespace) -> bool {
        matches!(reference, RustReferenceNamespace::Any)
            || matches!(
                (self, reference),
                (
                    Self::Type,
                    RustReferenceNamespace::Type | RustReferenceNamespace::PathPrefix
                ) | (Self::Value, RustReferenceNamespace::Value)
                    | (Self::Macro, RustReferenceNamespace::Macro)
                    | (Self::Module, RustReferenceNamespace::PathPrefix)
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustSymbolIdentity {
    pub file: ProjectFile,
    pub module: ModuleKey,
    pub name: String,
    pub namespace: RustSymbolNamespace,
}

impl RustSymbolIdentity {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn fq_name(&self) -> String {
        let package = self.module.package();
        if package.is_empty() {
            self.name.clone()
        } else {
            format!("{package}.{}", self.name)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustImportExtent {
    Module {
        start: usize,
        end: usize,
    },
    LocalOnly {
        module_start: usize,
        module_end: usize,
        start: usize,
        end: usize,
    },
}

impl RustImportExtent {
    pub fn contains(&self, byte: usize) -> bool {
        match self {
            Self::Module { start, end } => *start <= byte && byte < *end,
            Self::LocalOnly {
                module_start,
                module_end,
                start,
                end,
            } => *module_start <= byte && byte < *module_end && *start <= byte && byte < *end,
        }
    }

    /// Whether the binding is confined to a function body, block, or closure.
    /// A visible local import shadows the enclosing module's own declaration of
    /// the same name, which is what makes it the answer rather than one of two.
    pub fn is_local_only(&self) -> bool {
        matches!(self, Self::LocalOnly { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ModuleKey {
    pub crate_root: String,
    pub components: Vec<String>,
}

impl ModuleKey {
    pub fn new(file: &ProjectFile, module: &str) -> Self {
        let caches = crate::crate_naming::RustCrateNamingCaches::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
        );
        Self::new_with(&caches, file, module)
    }

    pub fn new_with(
        caches: &crate::crate_naming::RustCrateNamingCaches,
        file: &ProjectFile,
        module: &str,
    ) -> Self {
        let crate_root = crate::imports::rust_crate_root_package_with(caches, file);
        Self::with_crate_root(&crate_root, module)
    }

    /// Construct a module key when the file's Cargo-root package is already
    /// known. Query-scoped usage walks derive that identity once and should
    /// not rediscover it while composing aliases and import edges.
    pub fn with_crate_root(crate_root: &str, module: &str) -> Self {
        let relative = if module == crate_root {
            ""
        } else {
            module
                .strip_prefix(crate_root)
                .and_then(|suffix| suffix.strip_prefix('.'))
                .unwrap_or(module)
        };
        let components = relative
            .split('.')
            .filter(|component| !component.is_empty())
            .map(str::to_string)
            .collect();
        Self {
            crate_root: crate_root.to_string(),
            components,
        }
    }

    pub fn contains(&self, candidate: &Self) -> bool {
        self.crate_root == candidate.crate_root
            && candidate.components.starts_with(&self.components)
    }

    /// Heap bytes this key owns, for the memo cache's byte budget.
    pub fn weight_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + allocation_size(self.crate_root.capacity())
            + allocation_size(self.components.capacity() * std::mem::size_of::<String>())
            + self
                .components
                .iter()
                .map(|component| allocation_size(component.capacity()))
                .sum::<usize>()
    }

    pub fn parent(&self) -> Option<Self> {
        let mut components = self.components.clone();
        components.pop()?;
        Some(Self {
            crate_root: self.crate_root.clone(),
            components,
        })
    }

    pub fn with_suffix(&self, suffix: &[String]) -> Self {
        let mut components = Vec::with_capacity(self.components.len() + suffix.len());
        components.extend(self.components.iter().cloned());
        components.extend(suffix.iter().cloned());
        Self {
            crate_root: self.crate_root.clone(),
            components,
        }
    }

    pub fn package(&self) -> String {
        if self.crate_root.is_empty() {
            self.components.join(".")
        } else if self.components.is_empty() {
            self.crate_root.clone()
        } else {
            format!("{}.{}", self.crate_root, self.components.join("."))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Domain {
    Public,
    Crate(String),
    Module(ModuleKey),
}

impl Domain {
    /// Heap bytes this domain owns, for the memo cache's byte budget.
    pub fn weight_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Public => 0,
                Self::Crate(crate_root) => allocation_size(crate_root.capacity()),
                Self::Module(module) => module.weight_bytes() - std::mem::size_of::<ModuleKey>(),
            }
    }

    pub fn contains_module(&self, importer: &ModuleKey) -> bool {
        match self {
            Self::Public => true,
            Self::Crate(crate_package) => importer.crate_root == *crate_package,
            Self::Module(module) => module.contains(importer),
        }
    }

    pub fn intersect(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Public, domain) | (domain, Self::Public) => Some(domain.clone()),
            (Self::Crate(left), Self::Crate(right)) => {
                (left == right).then(|| Self::Crate(left.clone()))
            }
            (Self::Crate(crate_root), Self::Module(module))
            | (Self::Module(module), Self::Crate(crate_root)) => {
                (&module.crate_root == crate_root).then(|| Self::Module(module.clone()))
            }
            (Self::Module(left), Self::Module(right)) => {
                if left.contains(right) {
                    Some(Self::Module(right.clone()))
                } else if right.contains(left) {
                    Some(Self::Module(left.clone()))
                } else {
                    None
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RustOriginRoute {
    /// Import binding that introduced the route in the importing file.
    pub import_ordinal: u32,
    pub importer_module: ModuleKey,
    pub extent: RustImportExtent,
    pub path: Vec<String>,
    /// Whether this route came from `use path::*`. Glob imports have lower
    /// name-resolution precedence than explicit imports and local items.
    pub is_glob_import: bool,
    pub namespace: RustSymbolNamespace,
    pub origin: RustSymbolIdentity,
    pub domain: Domain,
    /// Files visited while following the re-export route to `origin`.
    pub route_files: Vec<ProjectFile>,
    pub provenance: RustRouteProvenance,
    pub cfg_condition: RustCfgCondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustMacroScopeKey {
    pub file: ProjectFile,
    pub module: ModuleKey,
}

#[derive(Debug, Clone)]
pub struct RustMacroScopeEdge {
    pub parent: RustMacroScopeKey,
    pub child: RustMacroScopeKey,
    pub declaration_start: usize,
    pub visibility_start: usize,
    /// Whether this mount imports its child's macros: `Yes` for a certain
    /// `macro_use` (outer attribute or the child's root `#![macro_use]`),
    /// `Possible` when only a `cfg_attr` may add it. A possible import keeps
    /// candidate discovery open but never selects a target.
    pub macro_use: RustMacroUseForm,
}

/// One macro's visible byte ranges per scope, the lazy form's answer shape.
pub type RustMacroScopeRanges = HashMap<RustMacroScopeKey, Vec<(usize, usize)>>;

#[derive(Debug, PartialEq, Eq)]
pub enum RustReferenceResolution {
    Exact(RustSymbolIdentity),
    Ambiguous(Vec<RustSymbolIdentity>),
    Unresolved,
}

impl RustReferenceResolution {
    pub fn is_exact(&self) -> bool {
        match self {
            Self::Exact(identity) => {
                let _ = identity;
                true
            }
            Self::Ambiguous(identities) => {
                let _ = identities;
                false
            }
            Self::Unresolved => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustModuleAliasRoute {
    pub target_file: ProjectFile,
    pub target_module: ModuleKey,
    pub domain: Domain,
    pub provenance: RustRouteProvenance,
}

impl From<RustCargoRouteKind> for RustRouteProvenance {
    fn from(kind: RustCargoRouteKind) -> Self {
        match kind {
            RustCargoRouteKind::CurrentLibrary => Self::CurrentLibrary,
            RustCargoRouteKind::Dependency => Self::Dependency,
        }
    }
}

/// Package names derived from one Rust file's path and nearest Cargo target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPathIdentity {
    /// The package path of the file itself.
    pub package: String,
    /// The package path that `crate::` resolves to from this file.
    pub crate_root_package: String,
}

impl RustPathIdentity {
    pub fn of(file: &ProjectFile) -> Self {
        let caches = crate::crate_naming::RustCrateNamingCaches::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
        );
        Self::of_with(&caches, file)
    }

    pub fn of_with(
        caches: &crate::crate_naming::RustCrateNamingCaches,
        file: &ProjectFile,
    ) -> Self {
        Self {
            package: crate::declarations::rust_package_name_with(caches, file),
            crate_root_package: crate::imports::rust_crate_root_package_with(caches, file),
        }
    }
}

/// The visibility domain a declared `visibility` gives an item owned by
/// `package` in `file`.
///
/// `is_actual_crate_root` re-spells the owner as the crate package when the file
/// IS a Cargo target root: `benches/b.rs` is its own crate, so a private item at
/// its file root is visible to the whole of that crate rather than only to the
/// path-derived module the file's location suggests.
pub fn direct_import_scope_for_module(
    file: &ProjectFile,
    package: &str,
    visibility: RustVisibility,
    is_actual_crate_root: bool,
) -> Option<Domain> {
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    direct_import_scope_for_module_with(&caches, file, package, visibility, is_actual_crate_root)
}

pub fn direct_import_scope_for_module_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
    package: &str,
    visibility: RustVisibility,
    is_actual_crate_root: bool,
) -> Option<Domain> {
    let identity = RustPathIdentity::of_with(caches, file);
    direct_import_scope_for_module_with_identity(
        package,
        visibility,
        is_actual_crate_root,
        &identity,
    )
}

/// The same visibility calculation when the caller already memoized the
/// path-derived identity for `file` within its query.
pub fn direct_import_scope_for_module_with_identity(
    package: &str,
    visibility: RustVisibility,
    is_actual_crate_root: bool,
    identity: &RustPathIdentity,
) -> Option<Domain> {
    let package = if is_actual_crate_root && package == identity.package {
        identity.crate_root_package.clone()
    } else {
        package.to_string()
    };
    match visibility {
        RustVisibility::Private | RustVisibility::SelfModule => Some(Domain::Module(
            ModuleKey::with_crate_root(&identity.crate_root_package, &package),
        )),
        RustVisibility::Public => Some(Domain::Public),
        RustVisibility::Crate => Some(Domain::Crate(identity.crate_root_package.clone())),
        RustVisibility::SuperModule => {
            let parent = package
                .rsplit_once('.')
                .map(|(parent, _)| parent.to_string())
                .unwrap_or_else(|| identity.crate_root_package.clone());
            Some(Domain::Module(ModuleKey::with_crate_root(
                &identity.crate_root_package,
                &parent,
            )))
        }
        RustVisibility::InPath(path) => {
            resolve_rust_module_segments_with_crate(&package, &identity.crate_root_package, &path)
                .map(|module| {
                    Domain::Module(ModuleKey::with_crate_root(
                        &identity.crate_root_package,
                        &module,
                    ))
                })
        }
    }
}

/// Whether `file` is a Cargo target root, and therefore its own crate.
pub fn rust_file_is_actual_crate_root(
    analyzer: &dyn RustFactSource,
    file: &ProjectFile,
) -> Result<bool, RustCargoRouteError> {
    rust_file_is_actual_crate_root_with(analyzer, file)
}

pub fn rust_file_is_actual_crate_root_with(
    analyzer: &dyn RustFactSource,
    file: &ProjectFile,
) -> Result<bool, RustCargoRouteError> {
    if !matches!(
        crate::graph_support::source_membership_with_completion(analyzer, file),
        brokk_bifrost_core::analyzer::project::SelectedSourceMembership::Selected(_)
    ) {
        return Ok(false);
    }
    let caches = analyzer.crate_naming_caches();
    let routes = analyzer.file_routes(file, None)?;
    // A partial answer that does not show the root is unknown, which reads as
    // a root, as in `RustUsageWalks::file_may_be_target_root`.
    Ok(crate::declarations::rust_package_name_with(caches, file)
        == crate::imports::rust_crate_root_package_with(caches, file)
        || routes.target_roots(file).contains(file)
        || !routes.is_complete())
}

impl RetainedBytes for ModuleKey {
    fn retained_bytes(&self) -> usize {
        self.weight_bytes()
    }
}

impl RetainedBytes for RustSymbolIdentity {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + crate::cache::string_bytes(&self.name)
            + self.module.weight_bytes()
            - std::mem::size_of::<ModuleKey>()
            + self.file.allocated_heap_bytes()
    }
}

/// Compose a stored, file-root-relative module name with the live file's
/// package name. The empty stored name is the file root itself.
pub fn compose_module(package: &str, stored: &str) -> String {
    if stored.is_empty() {
        package.to_string()
    } else if package.is_empty() {
        stored.to_string()
    } else {
        format!("{package}.{stored}")
    }
}
