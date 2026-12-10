//! The Rust usage vocabulary and the analyzer's usage entry points.
//!
//! Three things live here. The shared value types every usage answer is
//! phrased in -- module keys, visibility domains, symbol identities, import
//! edges and the route shapes -- which the store reader, the walks and the
//! graph scan all speak. The seed and reference capabilities on
//! [`RustUsageWalks`], which compose those walks into the answers
//! `scan_usages` and `usage_graph` ask for. And the `RustAnalyzer` methods
//! that are the outside world's way in.
//!
//! The former workspace-wide usage index is gone. The per-file
//! facts are rows in the store (`facts.rs`, read by `usage_queries.rs`) and
//! the cross-file composition is a memoized walk (`usage_walks.rs`), so
//! nothing workspace-sized is built or retained.

use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::rust_facts::RustMacroUseForm;
use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path;
use brokk_bifrost_core::analyzer::usages::model::{ExportEntry, ImportKind};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};

use crate::graph_support::{RustCargoRouteError, RustFactSource};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::collections::{BTreeSet, VecDeque};
use tree_sitter::Node;

use crate::cargo_routes::{RustCargoRouteKind, RustFileRoutes};
use crate::imports::{
    RustVisibility, resolve_rust_import_package_scoped, resolve_rust_module_segments_with_crate,
    rust_item_has_attribute,
};
use crate::lexical_scope::{
    RustCfgCondition, lexical_package_at_with, visible_import_binders_with_scopes_in_tree_with,
};
use crate::usage_queries::RustUsageQueries;
use crate::usage_walks::RustUsageWalks;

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

/// The module path reached by a declaration identity.
///
/// A module declaration is owned by its parent module in the identity model,
/// while a module route names the declared child. Keep that conversion in one
/// structured helper so route consumers agree on the representation.
pub(crate) fn module_route_for_identity(identity: &RustSymbolIdentity) -> ModuleKey {
    if identity.namespace == RustSymbolNamespace::Module {
        identity
            .module
            .with_suffix(std::slice::from_ref(&identity.name))
    } else {
        identity.module.clone()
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

pub struct RustBindingSeeds {
    roots: BTreeSet<CodeUnit>,
    root_origins: HashSet<RustSymbolIdentity>,
    root_identities: HashMap<CodeUnit, Vec<RustSymbolIdentity>>,
    canonical_identities: HashMap<RustSymbolIdentity, HashSet<RustSymbolIdentity>>,
    identities: HashSet<RustSymbolIdentity>,
    identity_domains: HashMap<RustSymbolIdentity, Vec<Domain>>,
    edges_by_importer: HashMap<ProjectFile, Vec<RustImportEdge>>,
    /// Files with verified import visibility, including consumers discovered
    /// through an unnamed binding propagated by a glob import.
    verified_importers: HashSet<ProjectFile>,
    /// Exact targets made visible by `use path::Item as _`. These are kept
    /// apart from `identities`: an underscore import enables trait visibility
    /// without creating a name that a reference can resolve.
    unnamed_visibility: Vec<RustUnnamedImportVisibility>,
}

impl RustBindingSeeds {
    /// Conservative storage charge, including the backing of shared handles.
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        let identities = |set: &HashSet<RustSymbolIdentity>| {
            allocation_size(set.capacity())
                + set.capacity() * std::mem::size_of::<RustSymbolIdentity>()
                + set
                    .iter()
                    .map(|identity| {
                        identity.retained_bytes() - std::mem::size_of::<RustSymbolIdentity>()
                    })
                    .sum::<usize>()
        };
        let root_bytes = self
            .roots
            .iter()
            .map(|unit| unit.allocated_bytes() + 4 * std::mem::size_of::<usize>())
            .sum::<usize>();
        root_bytes
            + identities(&self.root_origins)
            + identities(&self.identities)
            + self.root_identities.iter().map(|(root, values)| {
                root.allocated_bytes() + values.retained_bytes()
            }).sum::<usize>()
            + self.canonical_identities.iter().map(|(key, values)| {
                key.retained_bytes() + std::mem::size_of_val(values) + identities(values)
            }).sum::<usize>()
            + self.identity_domains.iter().map(|(key, values)| {
                key.retained_bytes() + std::mem::size_of_val(values)
                    + crate::cache::vec_buffer_bytes(values)
                    + values.iter().map(|domain| domain.weight_bytes() - std::mem::size_of::<Domain>()).sum::<usize>()
            }).sum::<usize>()
            + self.edges_by_importer.iter().map(|(file, edges)| {
                file.retained_bytes() + crate::cache::weight_import_edges(edges)
            }).sum::<usize>()
            + self.verified_importers.iter().map(RetainedBytes::retained_bytes).sum::<usize>()
            + crate::cache::vec_buffer_bytes(&self.unnamed_visibility)
            + self.unnamed_visibility.iter().map(|route| {
                route.target.retained_bytes() + route.importer.retained_bytes()
                    + route.importer_module.retained_bytes() + route.domain.weight_bytes()
                    + crate::cache::vec_buffer_bytes(&route.cfg_conditions)
                    + route.cfg_conditions.iter().map(RustCfgCondition::allocated_retained_bytes).sum::<usize>()
            }).sum::<usize>()
            // Spare buckets and control bytes for the populated maps and sets.
            + 4 * (self.root_identities.capacity() * std::mem::size_of::<(CodeUnit, Vec<RustSymbolIdentity>)>()
                + self.canonical_identities.capacity() * std::mem::size_of::<(RustSymbolIdentity, HashSet<RustSymbolIdentity>)>()
                + self.identity_domains.capacity() * std::mem::size_of::<(RustSymbolIdentity, Vec<Domain>)>()
                + self.edges_by_importer.capacity() * std::mem::size_of::<(ProjectFile, Vec<RustImportEdge>)>()
                + self.verified_importers.capacity() * std::mem::size_of::<ProjectFile>())
    }

    pub fn root_count(&self) -> usize {
        self.roots.len()
    }
}

/// One exact target made visible by an unnamed import route.
///
/// `cfg_conditions` is the conjunction collected across a direct unnamed
/// import and any public glob imports that propagate it. Keeping the route as
/// a separate value preserves compatible alternatives and avoids pretending
/// that the core four-valued cfg predicate can express conjunction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustUnnamedImportVisibility {
    pub target: RustSymbolIdentity,
    pub importer: ProjectFile,
    pub importer_module: ModuleKey,
    pub extent: RustImportExtent,
    pub domain: Domain,
    pub provenance: RustRouteProvenance,
    pub cfg_conditions: Vec<RustCfgCondition>,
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

/// The structured route that proves a macro invocation target was selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustMacroInvocationRoute {
    /// A module declaration carrying `#[macro_use]`, with the bytes recorded
    /// by the exact scope walk.
    MacroUseModule {
        declaration_start: usize,
        visibility_start: usize,
        parent: RustMacroScopeKey,
        child: RustMacroScopeKey,
    },
    /// As `MacroUseModule`, but the import is only possible (a `cfg_attr` that
    /// may add `macro_use`). It can make a candidate ambiguous, never exact.
    PossibleMacroUseModule {
        declaration_start: usize,
        visibility_start: usize,
        parent: RustMacroScopeKey,
        child: RustMacroScopeKey,
    },
    /// A root-level `#[macro_use] extern crate` binding.
    MacroUseExternCrate {
        crate_root: ProjectFile,
        importer_module: ModuleKey,
        extent: RustImportExtent,
    },
    /// A macro declared directly in the invocation's module.
    LocalModule { scope: RustMacroScopeKey },
    /// A prelude target explicitly present in the caller's selected facts.
    SelectedPrelude,
}

/// One macro candidate with the structured route that selected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustMacroInvocationCandidate {
    pub identity: RustSymbolIdentity,
    pub route: RustMacroInvocationRoute,
    pub provenance: RustRouteProvenance,
}

/// The authoritative selected macro-invocation answer. `Exact` carries both
/// identity and the structured route/provenance that selected it; ambiguous
/// and unresolved answers never promote a candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "the common exact answer carries its route without a heap allocation"
)]
pub enum RustMacroInvocationResolution {
    Exact(RustMacroInvocationTarget),
    Ambiguous(Vec<RustSymbolIdentity>),
    Unresolved,
    Incomplete(RustMacroInvocationIncomplete),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustMacroInvocationIncomplete {
    Cancelled,
}

/// An exact macro invocation target with its selected route evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustMacroInvocationTarget {
    pub identity: RustSymbolIdentity,
    pub route: RustMacroInvocationRoute,
    pub provenance: RustRouteProvenance,
}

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

impl RustBindingSeeds {
    pub fn candidate_names(&self) -> impl Iterator<Item = &str> {
        self.identities
            .iter()
            .map(|identity| identity.name.as_str())
    }

    pub(crate) fn roots(&self) -> impl Iterator<Item = &CodeUnit> {
        self.roots.iter()
    }

    /// Partition route-backed macro candidates against this selected context.
    pub fn resolve_macro_invocation_targets(
        &self,
        candidates: &[RustMacroInvocationCandidate],
    ) -> RustMacroInvocationResolution {
        fn route_rank(route: &RustMacroInvocationRoute) -> u8 {
            match route {
                RustMacroInvocationRoute::MacroUseModule { .. } => 0,
                RustMacroInvocationRoute::PossibleMacroUseModule { .. } => 0,
                RustMacroInvocationRoute::MacroUseExternCrate { .. } => 1,
                RustMacroInvocationRoute::LocalModule { .. } => 2,
                RustMacroInvocationRoute::SelectedPrelude => 3,
            }
        }

        fn provenance_rank(provenance: RustRouteProvenance) -> u8 {
            match provenance {
                RustRouteProvenance::Local => 0,
                RustRouteProvenance::CurrentLibrary => 1,
                RustRouteProvenance::Dependency => 2,
            }
        }

        let mut selected: Vec<&RustMacroInvocationCandidate> = candidates
            .iter()
            .filter(|candidate| self.root_origins.contains(&candidate.identity))
            .collect();
        if selected.len() != candidates.len() {
            return RustMacroInvocationResolution::Unresolved;
        }
        // Only a definite textual/import route shadows a prelude macro. A
        // possible import must retain the prelude as an alternative.
        if selected.iter().any(|candidate| {
            !matches!(
                candidate.route,
                RustMacroInvocationRoute::SelectedPrelude
                    | RustMacroInvocationRoute::PossibleMacroUseModule { .. }
            )
        }) {
            selected
                .retain(|candidate| candidate.route != RustMacroInvocationRoute::SelectedPrelude);
        }
        selected.sort_by(|left, right| {
            left.identity
                .file
                .cmp(&right.identity.file)
                .then_with(|| {
                    left.identity
                        .module
                        .crate_root
                        .cmp(&right.identity.module.crate_root)
                })
                .then_with(|| {
                    left.identity
                        .module
                        .components
                        .cmp(&right.identity.module.components)
                })
                .then_with(|| left.identity.name.cmp(&right.identity.name))
                .then_with(|| {
                    provenance_rank(left.provenance).cmp(&provenance_rank(right.provenance))
                })
                .then_with(|| route_rank(&left.route).cmp(&route_rank(&right.route)))
        });
        let mut identities: Vec<RustSymbolIdentity> = selected
            .iter()
            .map(|candidate| candidate.identity.clone())
            .collect();
        identities.dedup();
        // A possible import may or may not bring its macro into scope, so no
        // answer that depends on one is exact.
        if selected.iter().any(|candidate| {
            matches!(
                candidate.route,
                RustMacroInvocationRoute::PossibleMacroUseModule { .. }
            )
        }) {
            return RustMacroInvocationResolution::Ambiguous(identities);
        }
        match identities.as_slice() {
            [] => RustMacroInvocationResolution::Unresolved,
            [identity] => {
                let candidate = selected
                    .iter()
                    .find(|candidate| candidate.identity == *identity)
                    .expect("at least one selected candidate for the exact identity");
                RustMacroInvocationResolution::Exact(RustMacroInvocationTarget {
                    identity: identity.clone(),
                    route: candidate.route.clone(),
                    provenance: candidate.provenance,
                })
            }
            identities => RustMacroInvocationResolution::Ambiguous(identities.to_vec()),
        }
    }

    pub fn verified_importer_files(&self) -> impl Iterator<Item = &ProjectFile> {
        self.verified_importers.iter()
    }

    pub fn identities_in_file<'a>(
        &'a self,
        file: &'a ProjectFile,
    ) -> impl Iterator<Item = &'a RustSymbolIdentity> {
        self.identities
            .iter()
            .filter(move |identity| &identity.file == file)
    }

    pub fn unnamed_visibility(&self) -> impl Iterator<Item = &RustUnnamedImportVisibility> {
        self.unnamed_visibility.iter()
    }

    /// Visibility domains carried by the prepared seed closure.
    pub fn candidate_domains(&self) -> impl Iterator<Item = &Domain> {
        self.identity_domains.values().flatten()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RustModuleAliasRoute {
    pub target_file: ProjectFile,
    pub target_module: ModuleKey,
    pub domain: Domain,
    pub provenance: RustRouteProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustResolvedModuleRoute {
    pub target_file: ProjectFile,
    pub target_module: ModuleKey,
    pub provenance: RustRouteProvenance,
}

pub fn rust_mod_item_has_macro_use(module: Node<'_>, source: &str) -> bool {
    rust_item_has_attribute(module, source, "macro_use")
}

impl From<RustCargoRouteKind> for RustRouteProvenance {
    fn from(kind: RustCargoRouteKind) -> Self {
        match kind {
            RustCargoRouteKind::CurrentLibrary => Self::CurrentLibrary,
            RustCargoRouteKind::Dependency => Self::Dependency,
        }
    }
}

type RoutedExportTargets = crate::graph_support::RustRoutedAnswer<BTreeSet<(ProjectFile, String)>>;

/// The seed and reference capabilities, answered from the lazy cross-file
/// walks.
///
/// Each method here was a probe into a workspace-wide map before ExecPlan
/// Milestone 2c; the control flow is deliberately unchanged from that form,
/// because the milestone's acceptance bar was byte-for-byte parity of the
/// answers rather than a better algorithm.
impl RustUsageWalks<'_> {
    pub fn exact_root_for_resolution(
        &self,
        resolution: &RustReferenceResolution,
        seeds: &RustBindingSeeds,
    ) -> Option<CodeUnit> {
        let RustReferenceResolution::Exact(identity) = resolution else {
            return None;
        };
        let mut matches = seeds.roots.iter().filter(|root| {
            seeds
                .root_identities
                .get(*root)
                .is_some_and(|candidates| candidates.contains(identity))
        });
        let root = matches.next()?.clone();
        matches.next().is_none().then_some(root)
    }

    fn declaration_owner_visible_to(
        &self,
        analyzer: &dyn RustFactSource,
        identity: &RustSymbolIdentity,
        caller_file: &ProjectFile,
        caller_module: &ModuleKey,
    ) -> Result<bool, RustCargoRouteError> {
        if identity.file != *caller_file
            && !self.owners_intersect(&identity.file, caller_file)?
            && !self.files_may_share_target(&identity.file, caller_file)
        {
            return Ok(false);
        }
        if self
            .effective_module_domains_of(&identity.module)?
            .as_ref()
            .as_ref()
            .is_some_and(|domains| {
                domains.iter().any(|domain| {
                    domain_contains_module_for_file_with_routes(
                        analyzer.crate_naming_caches(),
                        domain,
                        &self.file_routes(caller_file),
                        caller_file,
                        caller_module,
                    )
                })
            })
        {
            return Ok(true);
        }
        if let Some(physical_root) = self.physical_root_of(&identity.file)
            && identity.module == physical_root
            && ((identity.file == *caller_file && physical_root.contains(caller_module))
                || (self.is_actual_crate_root(&identity.file)
                    && (self.owned_by(caller_file, &identity.file)?
                        || self.files_may_share_target(&identity.file, caller_file))))
        {
            return Ok(true);
        }
        Ok(false)
    }

    fn resolved_declaration_visible_to(
        &self,
        analyzer: &dyn RustFactSource,
        identity: &RustSymbolIdentity,
        caller_file: &ProjectFile,
        caller_module: &ModuleKey,
        provenance: RustRouteProvenance,
    ) -> Result<bool, RustCargoRouteError> {
        match provenance {
            RustRouteProvenance::Local => {
                self.declaration_owner_visible_to(analyzer, identity, caller_file, caller_module)
            }
            RustRouteProvenance::CurrentLibrary | RustRouteProvenance::Dependency => Ok(self
                .physical_root_of(&identity.file)
                .is_some_and(|root| root == identity.module)
                || self
                    .effective_module_domains_of(&identity.module)?
                    .as_ref()
                    .as_ref()
                    .is_some_and(|domains| domains.contains(&Domain::Public))),
        }
    }

    fn identity_visible_at(
        &self,
        _analyzer: &dyn RustFactSource,
        identity: &RustSymbolIdentity,
        caller_file: &ProjectFile,
        caller_byte: usize,
    ) -> Result<bool, RustCargoRouteError> {
        let Some(caller_module) = self.queries().module_at_byte(caller_file, caller_byte)? else {
            return Ok(false);
        };
        let files_share_visibility_domain = identity.file == *caller_file
            || self.owners_intersect(&identity.file, caller_file)?
            || self.files_may_share_target(&identity.file, caller_file);
        let caller_routes = self.file_routes(caller_file);
        let domain_reaches_caller = |domain: &Domain| {
            *domain == Domain::Public
                || (files_share_visibility_domain
                    && domain_contains_module_for_file_with_routes(
                        _analyzer.crate_naming_caches(),
                        domain,
                        &caller_routes,
                        caller_file,
                        &caller_module,
                    ))
        };
        let Some(domains) = self.declared_domains_of(identity)? else {
            return Ok(false);
        };
        Ok(
            match self
                .effective_module_domains_of(&identity.module)?
                .as_ref()
                .as_ref()
            {
                Some(module_domains) => domains
                    .iter()
                    .flat_map(|domain| {
                        module_domains
                            .iter()
                            .filter_map(|module_domain| domain.intersect(module_domain))
                    })
                    .any(|effective| domain_reaches_caller(&effective)),
                None => domains.iter().any(domain_reaches_caller),
            },
        )
    }

    /// Files that import one of the `seeds` (plus the seed files themselves).
    fn importers_of_seeds_while(
        &self,
        seeds: &RustBindingSeeds,
        keep_going: &impl Fn() -> bool,
    ) -> Result<Option<HashSet<ProjectFile>>, RustCargoRouteError> {
        if !keep_going() {
            return Ok(None);
        }
        let mut out = HashSet::default();
        for importer in seeds.verified_importer_files() {
            if !keep_going() {
                return Ok(None);
            }
            out.insert(importer.clone());
        }
        for importer in seeds.edges_by_importer.keys() {
            if !keep_going() {
                return Ok(None);
            }
            out.insert(importer.clone());
        }
        let mut target_modules = HashSet::default();
        for root in &seeds.roots {
            if !keep_going() {
                return Ok(None);
            }
            if let Some(identity) = self
                .identity_of(root)?
                .filter(|identity| identity.namespace == RustSymbolNamespace::Module)
            {
                target_modules.insert(
                    identity
                        .module
                        .with_suffix(std::slice::from_ref(&identity.name)),
                );
            }
        }
        for module in target_modules {
            for importer in self.importers_of_module(&module)? {
                if !keep_going() {
                    return Ok(None);
                }
                out.insert(importer);
            }
        }
        for root in &seeds.roots {
            // A module reference can be spelled through its crate-relative
            // path without naming an imported item, so it retains the broad
            // Cargo-target reachability route. Named targets are already
            // covered by their exact textual candidates and the verified
            // binding-seed importers above; admitting every file in the same
            // Cargo target makes a private item in a large library degenerate
            // into a near-workspace scan.
            if root.is_module() {
                for file in self.files_that_can_reference_target_of(root.source()).value {
                    if !keep_going() {
                        return Ok(None);
                    }
                    out.insert(file);
                }
            }
        }
        for identity in &seeds.identities {
            if !keep_going() {
                return Ok(None);
            }
            out.insert(identity.file.clone());
        }
        for root in &seeds.roots {
            if !keep_going() {
                return Ok(None);
            }
            out.insert(root.source().clone());
            for scope in self.macro_visible_ranges_of(root)?.keys() {
                if !keep_going() {
                    return Ok(None);
                }
                out.insert(scope.file.clone());
            }
        }
        if !keep_going() {
            return Ok(None);
        }
        Ok(Some(out))
    }

    fn matching_edges_for_importer<'seeds>(
        &self,
        importer: &ProjectFile,
        seeds: &'seeds RustBindingSeeds,
    ) -> impl Iterator<Item = &'seeds RustImportEdge> {
        seeds.edges_by_importer.get(importer).into_iter().flatten()
    }

    pub fn binding_seeds_while(
        &self,
        _analyzer: &dyn RustFactSource,
        roots: &BTreeSet<CodeUnit>,
        keep_going: &impl Fn() -> bool,
    ) -> Result<Option<RustBindingSeeds>, RustCargoRouteError> {
        let mut identities = HashSet::default();
        let mut identity_domains: HashMap<RustSymbolIdentity, Vec<Domain>> = HashMap::default();
        let mut root_identities: HashMap<CodeUnit, Vec<RustSymbolIdentity>> = HashMap::default();
        let mut canonical_identities: HashMap<RustSymbolIdentity, HashSet<RustSymbolIdentity>> =
            HashMap::default();
        let mut pending = VecDeque::new();
        for root in roots {
            if !keep_going() {
                return Ok(None);
            }
            let mut candidate_identities = self
                .identity_of(root)?
                .into_iter()
                .chain(self.value_constructor_identity_of(root)?)
                .collect::<Vec<_>>();
            if candidate_identities.is_empty() {
                candidate_identities.push(RustSymbolIdentity {
                    file: root.source().clone(),
                    module: ModuleKey::new_with(
                        _analyzer.crate_naming_caches(),
                        root.source(),
                        root.package_name(),
                    ),
                    name: root.identifier().to_string(),
                    namespace: RustSymbolNamespace::of(root).unwrap_or(RustSymbolNamespace::Value),
                });
            }
            for identity in candidate_identities {
                if !keep_going() {
                    return Ok(None);
                }
                root_identities
                    .entry(root.clone())
                    .or_default()
                    .push(identity.clone());
                identities.insert(identity.clone());
                canonical_identities
                    .entry(identity.clone())
                    .or_default()
                    .insert(identity.clone());
                if let Some(occurrences) = self.declared_domain_cfg_occurrences_of(&identity)? {
                    identity_domains
                        .entry(identity.clone())
                        .or_default()
                        .extend(occurrences.iter().map(|(domain, _)| domain.clone()));
                    pending.extend(occurrences.into_iter().map(|(domain, condition)| {
                        (
                            identity.clone(),
                            domain,
                            identity.clone(),
                            vec![condition],
                            RustRouteProvenance::Local,
                        )
                    }));
                }
            }
        }
        let mut edges_by_importer: HashMap<ProjectFile, Vec<RustImportEdge>> = HashMap::default();
        let mut visited = HashSet::default();
        let mut unnamed_visibility = Vec::new();
        let mut unnamed_pending = VecDeque::new();
        while let Some((target, domain, canonical_origin, route_conditions, route_provenance)) =
            pending.pop_front()
        {
            if !keep_going() {
                return Ok(None);
            }
            if !visited.insert((
                target.clone(),
                domain.clone(),
                canonical_origin.clone(),
                route_conditions.clone(),
                route_provenance,
            )) {
                continue;
            }
            for edge in self.edges_binding_identity(&target)? {
                if !keep_going() {
                    return Ok(None);
                }
                // A module-private alias may flow into actual descendant modules,
                // including modules backed by another file. Two different files
                // cannot, however, both be the same Rust module. Without this
                // guard root files such as lib.rs and main.rs collapse to the same
                // empty ModuleKey and a `pub(self) use` becomes a false barrel.
                if matches!(&domain, Domain::Module(module)
                    if *module == target.module
                        && *module == edge.importer_module
                        && target.file != edge.importer)
                {
                    continue;
                }
                if self
                    .effective_module_domains_of(&edge.target_module)?
                    .as_ref()
                    .as_ref()
                    .is_some_and(|domains| {
                        !domains
                            .iter()
                            .any(|domain| domain.contains_module(&edge.importer_module))
                    })
                {
                    continue;
                }
                let Some(effective_domain) = imported_identity_domain(&target, &domain, &edge)
                else {
                    continue;
                };
                if !effective_domain.contains_module(&edge.importer_module) {
                    continue;
                }
                let Some(edge_conditions) = combine_rust_cfg_conditions(
                    &route_conditions,
                    std::slice::from_ref(&edge.cfg_condition),
                ) else {
                    continue;
                };
                let edge_provenance =
                    combine_rust_route_provenance(route_provenance, edge.provenance);
                let mut matched = edge.clone();
                matched.namespace = Some(target.namespace);
                if matches!(&matched.kind, RustImportEdgeKind::Glob) {
                    matched.kind = RustImportEdgeKind::Named {
                        imported_name: target.name.clone(),
                        local_name: target.name.clone(),
                    };
                }
                if let RustImportEdgeKind::Namespace { local_name } = &matched.kind {
                    matched.kind = RustImportEdgeKind::Qualified(vec![
                        local_name.clone(),
                        target.name.clone(),
                    ]);
                }
                edges_by_importer
                    .entry(edge.importer.clone())
                    .or_default()
                    .push(matched.clone());
                if matches!(&matched.kind, RustImportEdgeKind::Unnamed { .. }) {
                    let route = RustUnnamedImportVisibility {
                        target: canonical_origin.clone(),
                        importer: edge.importer.clone(),
                        importer_module: edge.importer_module.clone(),
                        extent: edge.extent.clone(),
                        domain: effective_domain.clone(),
                        provenance: edge_provenance,
                        cfg_conditions: edge_conditions.clone(),
                    };
                    if edge.propagate_alias {
                        unnamed_pending.push_back(route.clone());
                    }
                    if !unnamed_visibility.contains(&route) {
                        unnamed_visibility.push(route);
                    }
                }
                if edge.propagate_alias {
                    let RustImportEdgeKind::Named { local_name, .. } = &matched.kind else {
                        continue;
                    };
                    let alias = RustSymbolIdentity {
                        file: edge.importer.clone(),
                        module: edge.importer_module.clone(),
                        name: local_name.clone(),
                        namespace: target.namespace,
                    };
                    identities.insert(alias.clone());
                    canonical_identities
                        .entry(alias.clone())
                        .or_default()
                        .insert(canonical_origin.clone());
                    identity_domains
                        .entry(alias.clone())
                        .or_default()
                        .push(effective_domain.clone());
                    pending.push_back((
                        alias,
                        effective_domain,
                        canonical_origin.clone(),
                        edge_conditions,
                        edge_provenance,
                    ));
                }
            }
        }
        if !keep_going() {
            return Ok(None);
        }
        if self
            .propagate_unnamed_visibility(
                &mut unnamed_visibility,
                &mut unnamed_pending,
                keep_going,
            )?
            .is_none()
        {
            return Ok(None);
        }
        let mut verified_importers = HashSet::default();
        for importer in edges_by_importer.keys() {
            if !keep_going() {
                return Ok(None);
            }
            verified_importers.insert(importer.clone());
        }
        for route in &unnamed_visibility {
            if !keep_going() {
                return Ok(None);
            }
            verified_importers.insert(route.importer.clone());
        }
        if !keep_going() {
            return Ok(None);
        }
        Ok(Some(RustBindingSeeds {
            roots: roots.clone(),
            root_origins: root_identities.values().flatten().cloned().collect(),
            root_identities,
            canonical_identities,
            identities,
            identity_domains,
            edges_by_importer,
            verified_importers,
            unnamed_visibility,
        }))
    }

    fn propagate_unnamed_visibility(
        &self,
        visibility: &mut Vec<RustUnnamedImportVisibility>,
        pending: &mut VecDeque<RustUnnamedImportVisibility>,
        keep_going: &impl Fn() -> bool,
    ) -> Result<Option<()>, RustCargoRouteError> {
        let mut visited = HashSet::default();
        while let Some(route) = pending.pop_front() {
            if !keep_going() {
                return Ok(None);
            }
            let key = (
                route.target.clone(),
                route.importer.clone(),
                route.importer_module.clone(),
                route.domain.clone(),
                route.provenance,
                rust_import_extent_key(&route.extent),
                route.cfg_conditions.clone(),
            );
            if !visited.insert(key) {
                continue;
            }
            let edges =
                self.unnamed_glob_import_edges_of(&route.importer_module, &route.importer)?;
            if !keep_going() {
                return Ok(None);
            }
            for edge in edges
                .iter()
                .filter(|edge| route.domain.contains_module(&edge.importer_module))
            {
                if !keep_going() {
                    return Ok(None);
                }
                let Some(domain) =
                    self.effective_import_domain(&route.target, &route.domain, edge)?
                else {
                    continue;
                };
                let Some(cfg_conditions) = combine_rust_cfg_conditions(
                    &route.cfg_conditions,
                    std::slice::from_ref(&edge.cfg_condition),
                ) else {
                    continue;
                };
                let propagated = RustUnnamedImportVisibility {
                    target: route.target.clone(),
                    importer: edge.importer.clone(),
                    importer_module: edge.importer_module.clone(),
                    extent: edge.extent.clone(),
                    domain,
                    provenance: combine_rust_route_provenance(route.provenance, edge.provenance),
                    cfg_conditions,
                };
                if !visibility.contains(&propagated) {
                    visibility.push(propagated.clone());
                    if edge.propagate_alias {
                        pending.push_back(propagated);
                    }
                }
            }
        }
        Ok(keep_going().then_some(()))
    }

    pub fn export_targets_from_files(
        &self,
        analyzer: &dyn RustFactSource,
        module_files: &[ProjectFile],
        export_name: &str,
    ) -> Result<Option<BTreeSet<(ProjectFile, String)>>, RustCargoRouteError> {
        self.export_targets_from_files_answer(analyzer, module_files, export_name)?
            .map(|answer| {
                if answer.complete {
                    Ok(answer.value)
                } else {
                    Err(RustCargoRouteError::Unavailable)
                }
            })
            .transpose()
    }

    fn export_targets_from_files_answer(
        &self,
        analyzer: &dyn RustFactSource,
        module_files: &[ProjectFile],
        export_name: &str,
    ) -> Result<Option<RoutedExportTargets>, RustCargoRouteError> {
        enum Work {
            Visit {
                file: ProjectFile,
                name: String,
                reached_through_reexport: bool,
            },
            DeclarationFallback {
                files: Vec<ProjectFile>,
                name: String,
                target_count: usize,
            },
        }

        let keep_going = || !self.cancelled();
        let mut targets = BTreeSet::new();
        let mut visited = HashSet::default();
        let mut pending = module_files
            .iter()
            .rev()
            .map(|file| Work::Visit {
                file: file.clone(),
                name: export_name.to_string(),
                reached_through_reexport: false,
            })
            .collect::<Vec<_>>();
        while let Some(work) = pending.pop() {
            if self.cancelled() {
                return Ok(None);
            }
            let (module_file, export_name, reached_through_reexport) = match work {
                Work::DeclarationFallback {
                    files,
                    name,
                    target_count,
                } => {
                    if targets.len() == target_count {
                        match rust_declaration_targets_in_files_while(
                            analyzer,
                            &files,
                            &name,
                            &keep_going,
                        ) {
                            Ok(found) => targets.extend(found),
                            Err(RustCargoRouteError::Cancelled) => return Ok(None),
                            Err(error) => return Err(error),
                        }
                    }
                    continue;
                }
                Work::Visit {
                    file,
                    name,
                    reached_through_reexport,
                } => (file, name, reached_through_reexport),
            };
            if !visited.insert((
                module_file.clone(),
                export_name.clone(),
                reached_through_reexport,
            )) {
                continue;
            }
            if !self.is_analyzed(&module_file) {
                continue;
            }
            let index = match analyzer
                .export_index_of_while(&module_file, &keep_going)
                .map_err(RustCargoRouteError::from)
            {
                Ok(index) => index,
                Err(RustCargoRouteError::Cancelled) => return Ok(None),
                Err(error) => return Err(error),
            };

            for star in index.reexport_stars.iter().rev() {
                let files = self.resolve(&module_file, &star.module_specifier);
                pending.push(Work::DeclarationFallback {
                    files: files.clone(),
                    name: export_name.clone(),
                    target_count: targets.len(),
                });
                pending.extend(files.into_iter().rev().map(|file| Work::Visit {
                    file,
                    name: export_name.clone(),
                    reached_through_reexport: true,
                }));
            }

            if let Some(entry) = index.exports_by_name.get(&export_name) {
                match entry {
                    ExportEntry::Local { local_name } => {
                        targets.insert((module_file.clone(), local_name.clone()));
                    }
                    ExportEntry::ReexportedNamed {
                        module_specifier,
                        imported_name,
                    } => {
                        let files = self.resolve(&module_file, module_specifier);
                        pending.push(Work::DeclarationFallback {
                            files: files.clone(),
                            name: imported_name.clone(),
                            target_count: targets.len(),
                        });
                        pending.extend(files.into_iter().rev().map(|file| Work::Visit {
                            file,
                            name: imported_name.clone(),
                            reached_through_reexport: true,
                        }));
                    }
                    ExportEntry::Default { .. } | ExportEntry::ReexportedModule { .. } => {}
                }
            }
            if reached_through_reexport {
                pending.push(Work::DeclarationFallback {
                    files: vec![module_file],
                    name: export_name,
                    target_count: targets.len(),
                });
            }
        }
        Ok(
            keep_going().then_some(crate::graph_support::RustRoutedAnswer {
                value: targets,
                complete: self.has_closed_reads(),
            }),
        )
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

fn domain_contains_module_for_file_with_routes(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    domain: &Domain,
    routes: &RustFileRoutes,
    caller_file: &ProjectFile,
    caller_module: &ModuleKey,
) -> bool {
    // A partial answer may omit the root that puts the caller in the domain,
    // so it does not reject.
    if domain.contains_module(caller_module) || !routes.is_complete() {
        return true;
    }
    let target_roots = routes
        .target_roots(caller_file)
        .iter()
        .map(|root| {
            ModuleKey::new_with(
                caches,
                root,
                &crate::declarations::rust_package_name_with(caches, root),
            )
        })
        .collect::<Vec<_>>();
    match domain {
        Domain::Public => true,
        Domain::Crate(crate_package) => target_roots
            .iter()
            .any(|root| root.crate_root == *crate_package),
        Domain::Module(domain_module) => target_roots.iter().any(|root| {
            root.crate_root == domain_module.crate_root
                && caller_module
                    .components
                    .starts_with(&domain_module.components)
        }),
    }
}

fn rust_declaration_targets_in_files_while(
    analyzer: &dyn RustFactSource,
    files: &[ProjectFile],
    name: &str,
    keep_going: &dyn Fn() -> bool,
) -> Result<Vec<(ProjectFile, String)>, RustCargoRouteError> {
    let mut targets = Vec::new();
    for file in files {
        if !keep_going() {
            return Err(RustCargoRouteError::Cancelled);
        }
        for unit in analyzer.declarations(file) {
            if !keep_going() {
                return Err(RustCargoRouteError::Cancelled);
            }
            if unit.identifier() == name
                && crate::graph_support::is_rust_export_visible_declaration(analyzer, &unit)?
            {
                targets.push((unit.source().clone(), unit.identifier().to_string()));
            }
        }
    }
    targets.sort();
    targets.dedup();
    Ok(targets)
}

/// Candidate files: those importing a seed, plus the seed files themselves.
pub fn usage_importers(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    seeds: &RustBindingSeeds,
) -> Result<HashSet<ProjectFile>, RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        usage_candidate_files_from_binding_seeds_while(analyzer, token, seeds, &|| true)?
            .ok_or(RustCargoRouteError::Cancelled)
    })
}

fn usage_walks_while<'analyzer>(
    analyzer: &'analyzer dyn RustFactSource,
    token: QueryToken<'analyzer>,
    keep_going: &'analyzer (impl Fn() -> bool + Sync),
) -> Result<Option<RustUsageWalks<'analyzer>>, RustCargoRouteError> {
    let walks = RustUsageWalks::new_while(analyzer, token, keep_going)?;
    if !keep_going() {
        return Ok(None);
    }
    Ok(Some(walks))
}

/// Candidate files derived from binding seeds that a caller already prepared.
///
/// This is the second half of [`usage_candidate_files_while`]. Keeping it public
/// lets an analysis-layer query retain the expensive binding-seed result for its
/// semantic scan instead of rebuilding it only to recover the same file set.
pub fn usage_candidate_files_from_binding_seeds_while(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    seeds: &RustBindingSeeds,
    keep_going: &(impl Fn() -> bool + Sync),
) -> Result<Option<HashSet<ProjectFile>>, RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        let Some(walks) = usage_walks_while(analyzer, token, keep_going)? else {
            return Ok(None);
        };
        walks.importers_of_seeds_while(seeds, keep_going)
    })
}

pub fn usage_binding_seeds_while(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    roots: &BTreeSet<CodeUnit>,
    keep_going: &(impl Fn() -> bool + Sync),
) -> Result<Option<RustBindingSeeds>, RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        let Some(walks) = usage_walks_while(analyzer, token, keep_going)? else {
            return Ok(None);
        };
        walks.binding_seeds_while(analyzer, roots, keep_going)
    })
}

/// Canonical local binding identities for a target, including named private
/// imports that can be imported again by descendant modules.
pub fn usage_binding_seeds(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    roots: &BTreeSet<CodeUnit>,
) -> Result<RustBindingSeeds, RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        RustUsageWalks::new(analyzer, token)?
            .binding_seeds_while(analyzer, roots, &|| true)?
            .ok_or(RustCargoRouteError::Cancelled)
    })
}

/// `(direct_names, qualified_names)` — local names that bind a seed directly
/// (`use path::Item;`) and exact paths that reach a seed through a namespace
/// binding (`use crate_name;` followed by `crate_name::Item`).
pub fn usage_binding_names(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    seeds: &RustBindingSeeds,
) -> Result<(HashSet<String>, HashSet<String>), RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        let mut direct = HashSet::default();
        let mut qualified = HashSet::default();
        for edge in seeds.edges_by_importer.get(file).into_iter().flatten() {
            match &edge.kind {
                RustImportEdgeKind::Namespace { local_name } => {
                    qualified.extend(
                        seeds
                            .identities
                            .iter()
                            .filter(|identity| identity.file == edge.target_file)
                            .map(|identity| format!("{}::{}", local_name, identity.name)),
                    );
                }
                RustImportEdgeKind::Named { local_name, .. } => {
                    direct.insert(local_name.clone());
                }
                RustImportEdgeKind::Unnamed { .. } | RustImportEdgeKind::Glob => {}
                RustImportEdgeKind::Qualified(name) => {
                    qualified.insert(name.join("::"));
                }
            }
        }
        let walks = if seeds.roots.iter().any(CodeUnit::is_macro) {
            Some(RustUsageWalks::new(analyzer, token)?)
        } else {
            None
        };
        for root in seeds.roots.iter().filter(|root| root.is_macro()) {
            let Some(walks) = walks.as_ref() else {
                continue;
            };
            if walks
                .macro_visible_ranges_of(root)?
                .keys()
                .any(|scope| &scope.file == file)
            {
                direct.insert(root.identifier().to_string());
            }
        }
        Ok((direct, qualified))
    })
}

/// All local names in `file` binding a seed (direct or namespace) — the
/// owner-binding names the member scan keys on.
pub fn usage_binding_local_names(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    seeds: &RustBindingSeeds,
) -> Result<HashSet<String>, RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        Ok(RustUsageWalks::new(analyzer, token)?
            .matching_edges_for_importer(file, seeds)
            .filter_map(|edge| match &edge.kind {
                RustImportEdgeKind::Named { local_name, .. }
                | RustImportEdgeKind::Namespace { local_name } => Some(local_name.clone()),
                RustImportEdgeKind::Qualified(path) => path.first().cloned(),
                RustImportEdgeKind::Unnamed { .. } | RustImportEdgeKind::Glob => None,
            })
            .collect())
    })
}

pub fn usage_exact_root_for_resolution_with_walks(
    walks: &RustUsageWalks<'_>,
    resolution: &RustReferenceResolution,
    seeds: &RustBindingSeeds,
) -> Option<CodeUnit> {
    walks.exact_root_for_resolution(resolution, seeds)
}

/// Resolve a path prefix through the nearest visible namespace import.
///
/// The regular module-alias table only contains imports owned by a module. A
/// `use` inside a function (or another local scope) is therefore absent from
/// that table, even though Rust resolves the binding at the reference site.
/// Keep this route query-local: the visible binder is authoritative, and an
/// unresolved local namespace must not fall through to a relative module path.
///
/// `None` means no binder at this byte binds the prefix's first segment, which
/// is the only case where the caller may fall back to relative resolution.
#[allow(clippy::too_many_arguments)]
fn visible_namespace_module_routes(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    walks: &RustUsageWalks<'_>,
    queries: &RustUsageQueries<'_>,
    file: &ProjectFile,
    module: &ModuleKey,
    byte: usize,
    path_prefix: &[&str],
    leading_absolute: bool,
) -> Result<Option<Vec<RustResolvedModuleRoute>>, RustCargoRouteError> {
    let Some(first) = path_prefix.first() else {
        return Ok(None);
    };
    let Some(syntax) = analyzer.prepared_syntax(token, file) else {
        return Ok(None);
    };
    let leading_absolute_local = leading_absolute && walks.uses_rust_2015_edition(file);
    let admitted = |provenance| {
        rust_route_provenance_is_admitted(provenance, leading_absolute, leading_absolute_local)
    };
    for (scope_start, binder) in visible_import_binders_with_scopes_in_tree_with(
        analyzer.lexical_caches(),
        syntax.tree().root_node(),
        syntax.source(),
        byte,
    ) {
        let Some(binding) = binder.bindings.get(*first) else {
            continue;
        };
        let base_segments = parse_symbol_path(Language::Rust, &binding.module_specifier);
        if base_segments.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let lexical_package = lexical_package_at_with(
            analyzer.lexical_caches(),
            &module.package(),
            syntax.source(),
            scope_start,
        );
        let mut base_routes = walks.resolve_segments(file, &lexical_package, &base_segments)?;
        base_routes.retain(|route| admitted(route.provenance));

        let resolve_routes = |mut segments: Vec<String>| -> Result<_, RustCargoRouteError> {
            segments.extend(
                path_prefix
                    .iter()
                    .skip(1)
                    .map(|segment| (*segment).to_string()),
            );
            let mut routes = walks.resolve_segments(file, &lexical_package, &segments)?;
            routes.retain(|route| admitted(route.provenance));
            Ok(routes)
        };

        match binding.kind {
            ImportKind::Namespace => return Ok(Some(resolve_routes(base_segments)?)),
            ImportKind::Named => {
                let Some(imported_name) = binding.imported_name.as_deref() else {
                    return Ok(Some(Vec::new()));
                };

                let mut module_item = false;
                let mut type_item = false;
                let mut value_or_macro_item = false;
                // One indexed short-name lookup for the whole route set: the
                // answer does not depend on the route, only the filter does.
                let named = queries.identities_named(imported_name)?;
                for route in &base_routes {
                    let mut candidate_identities = Vec::new();
                    for (identity, _) in &named {
                        let same_owner = identity.file == route.target_file
                            || walks.owners_intersect(&identity.file, &route.target_file)?;
                        if (same_owner
                            || walks.files_may_share_target(&identity.file, &route.target_file))
                            && identity.module == route.target_module
                        {
                            candidate_identities.push(identity.clone());
                        }
                    }
                    if candidate_identities.is_empty() {
                        let export_targets = walks
                            .export_targets_from_files(
                                analyzer,
                                std::slice::from_ref(&route.target_file),
                                imported_name,
                            )?
                            .ok_or(RustCargoRouteError::Cancelled)?;
                        candidate_identities = Vec::new();
                        for (target_file, target_name) in export_targets {
                            candidate_identities.extend(
                                queries
                                    .identities_in_file_named(&target_file, &target_name)?
                                    .into_iter()
                                    .map(|(identity, _)| identity),
                            );
                        }
                    }
                    for identity in candidate_identities {
                        match identity.namespace {
                            RustSymbolNamespace::Module => module_item = true,
                            RustSymbolNamespace::Type => type_item = true,
                            RustSymbolNamespace::Value | RustSymbolNamespace::Macro => {
                                value_or_macro_item = true;
                            }
                        }
                    }
                }

                if module_item && !type_item {
                    let mut segments = base_segments.clone();
                    segments.push(imported_name.to_string());
                    return Ok(Some(resolve_routes(segments)?));
                }
                if value_or_macro_item && !module_item && !type_item {
                    // Value- and macro-only imports do not occupy the
                    // type/module namespace. Keep searching for an outer
                    // binder with the same alias, such as a module import.
                    continue;
                }
                // A named type, module, or unresolved item is authoritative at
                // this scope. Do not use a relative path fallback that could
                // resolve a different declaration.
                return Ok(Some(Vec::new()));
            }
            ImportKind::Default | ImportKind::CommonJsRequire | ImportKind::Glob => {
                return Ok(Some(Vec::new()));
            }
        }
    }
    Ok(None)
}

fn rust_route_provenance_is_admitted(
    provenance: RustRouteProvenance,
    leading_absolute: bool,
    leading_absolute_local: bool,
) -> bool {
    !leading_absolute
        || matches!(
            provenance,
            RustRouteProvenance::CurrentLibrary | RustRouteProvenance::Dependency
        )
        || (leading_absolute_local && provenance == RustRouteProvenance::Local)
}

/// The seed identities a resolved module route can name under `terminal`.
///
/// Two sources, exactly as the v1 index had: declarations the target file makes
/// in that module, and re-export origin routes the target file publishes under
/// the same terminal name.
#[allow(clippy::too_many_arguments)]
fn seed_identities_for_resolved_module_route(
    analyzer: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    queries: &RustUsageQueries<'_>,
    seeds: &RustBindingSeeds,
    file: &ProjectFile,
    module: &ModuleKey,
    resolved: &RustResolvedModuleRoute,
    terminal: &str,
    namespace: RustReferenceNamespace,
) -> Result<HashSet<RustSymbolIdentity>, RustCargoRouteError> {
    let mut matches = HashSet::default();
    for (identity, declared_domains) in
        queries.identities_in_file_named(&resolved.target_file, terminal)?
    {
        let domains = seeds
            .identity_domains
            .get(&identity)
            .unwrap_or(&declared_domains);
        if identity.module == resolved.target_module
            && identity.namespace.accepts(namespace)
            && domains.iter().any(|domain| domain.contains_module(module))
            && walks.resolved_declaration_visible_to(
                analyzer,
                &identity,
                file,
                module,
                resolved.provenance,
            )?
        {
            matches.insert(identity);
        }
    }
    // A file-backed module has two structured representations: its `mod`
    // declaration in the parent file and the file backing the child module.
    // The route points at the latter, while the query target may be the
    // former. Preserve that parent declaration when it names this route.
    let mut parent_witnesses = Vec::new();
    for identity in &seeds.root_origins {
        if identity.namespace != RustSymbolNamespace::Module
            || !identity.namespace.accepts(namespace)
            || module_route_for_identity(identity) != resolved.target_module
            || !seeds
                .identity_domains
                .get(identity)
                .is_some_and(|domains| domains.iter().any(|domain| domain.contains_module(module)))
        {
            continue;
        }
        let same_owner = identity.file == resolved.target_file
            || walks.owners_intersect(&identity.file, &resolved.target_file)?;
        let related_target = walks.files_may_share_target(&identity.file, &resolved.target_file);
        if same_owner || related_target {
            parent_witnesses.push(identity.clone());
        }
    }
    for identity in parent_witnesses {
        if walks.resolved_declaration_visible_to(
            analyzer,
            &identity,
            file,
            module,
            resolved.provenance,
        )? {
            matches.insert(identity);
        }
    }
    let origin_routes = walks.origin_routes_for_module_name(
        &resolved.target_file,
        &resolved.target_module,
        terminal,
        namespace,
    )?;
    matches.extend(
        origin_routes
            .into_iter()
            .filter(|route| route.domain.contains_module(module))
            .map(|route| route.origin),
    );
    Ok(matches)
}

/// Whether two guard sets are proven to be alternatives of one declaration.
///
/// Both must be non-empty and every pairing must be a proven exclusion; an
/// `Unknown` on either side proves nothing and leaves the candidates competing.
fn cfg_conditions_proven_disjoint(left: &[RustCfgCondition], right: &[RustCfgCondition]) -> bool {
    !left.is_empty()
        && !right.is_empty()
        && left.iter().all(|left| {
            right
                .iter()
                .all(|right| left.proven_mutually_exclusive(right))
        })
}

/// Join two route guard sets without inventing a richer cfg predicate.
///
/// A route is impossible when any guard on it excludes any other guard. The
/// surviving conditions are canonicalized as a set so cycles cannot create
/// ever-growing copies of the same conjunction.
pub(crate) fn combine_rust_cfg_conditions(
    left: &[RustCfgCondition],
    right: &[RustCfgCondition],
) -> Option<Vec<RustCfgCondition>> {
    let mut conditions = left.to_vec();
    for condition in right {
        if !conditions.contains(condition) {
            conditions.push(condition.clone());
        }
    }
    conditions.sort();
    conditions.dedup();
    let has_contradiction = conditions.iter().enumerate().any(|(index, left)| {
        conditions[index + 1..]
            .iter()
            .any(|right| left.proven_mutually_exclusive(right))
    });
    (!has_contradiction).then_some(conditions)
}

pub(crate) fn combine_rust_route_provenance(
    left: RustRouteProvenance,
    right: RustRouteProvenance,
) -> RustRouteProvenance {
    left.max(right)
}

fn rust_import_extent_key(extent: &RustImportExtent) -> (u8, usize, usize, usize, usize) {
    match extent {
        RustImportExtent::Module { start, end } => (0, *start, *end, 0, 0),
        RustImportExtent::LocalOnly {
            module_start,
            module_end,
            start,
            end,
        } => (1, *module_start, *module_end, *start, *end),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn usage_reference_at_with_walks(
    analyzer: &dyn RustFactSource,
    walks: &RustUsageWalks<'_>,
    file: &ProjectFile,
    seeds: &RustBindingSeeds,
    segments: &[&str],
    byte: usize,
    namespace: RustReferenceNamespace,
    root_shadowed: bool,
    leading_absolute: bool,
) -> crate::graph_support::ReferenceContextResult<RustReferenceResolution> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        if segments.is_empty() || (root_shadowed && !leading_absolute) {
            return Ok(RustReferenceResolution::Unresolved);
        }
        let token = walks.token();
        let queries = walks.queries();
        let Some(module) = queries.module_at_byte(file, byte)? else {
            return Ok(RustReferenceResolution::Unresolved);
        };
        let module = &module;
        let leading_absolute_local = leading_absolute && walks.uses_rust_2015_edition(file);
        if segments.len() == 1
            && namespace != RustReferenceNamespace::Macro
            && !root_shadowed
            && !leading_absolute
        {
            let local_seed_identities = seeds
                .identities_in_file(file)
                .filter(|identity| {
                    identity.name == segments[0]
                        && identity.module == *module
                        && identity.namespace.accepts(namespace)
                        && seeds
                            .identity_domains
                            .get(*identity)
                            .is_some_and(|domains| {
                                domains.iter().any(|domain| domain.contains_module(module))
                            })
                })
                .cloned()
                .collect::<Vec<_>>();
            if let [identity] = local_seed_identities.as_slice()
                && seeds.root_origins.contains(identity)
                && scoped_explicit_import(analyzer, token, file, byte, segments[0])?.is_none()
            {
                return Ok(RustReferenceResolution::Exact(identity.clone()));
            }
        }
        let absolute_route_admitted = |provenance| {
            rust_route_provenance_is_admitted(provenance, leading_absolute, leading_absolute_local)
        };
        let origin_routes = walks
            .origin_routes_for_point(
                file,
                module,
                byte,
                segments,
                namespace,
                absolute_route_admitted,
            )?
            .into_iter()
            .filter(|route| route.domain.contains_module(module))
            .collect::<Vec<_>>();
        // A `use` inside a function body shadows the enclosing module's own
        // declaration of the same name for the rest of that body, so the local
        // import is the answer rather than one of two competing ones (#1377).
        let local_import_visible = origin_routes
            .iter()
            .any(|route| !route.is_glob_import && route.extent.is_local_only());
        let mut matches: HashSet<RustSymbolIdentity> = origin_routes
            .iter()
            .map(|route| route.origin.clone())
            .collect();
        // The guards each candidate was written under, so that two candidates whose
        // guards are proven disjoint read as alternatives of one declaration.
        let mut candidate_conditions: HashMap<RustSymbolIdentity, Vec<RustCfgCondition>> =
            HashMap::default();
        let mut higher_precedence_conditions: HashMap<RustSymbolIdentity, Vec<RustCfgCondition>> =
            HashMap::default();
        let mut glob_conditions: HashMap<RustSymbolIdentity, Vec<RustCfgCondition>> =
            HashMap::default();
        for route in &origin_routes {
            candidate_conditions
                .entry(route.origin.clone())
                .or_default()
                .push(route.cfg_condition.clone());
            let conditions = if route.is_glob_import {
                &mut glob_conditions
            } else {
                &mut higher_precedence_conditions
            };
            conditions
                .entry(route.origin.clone())
                .or_default()
                .push(route.cfg_condition.clone());
        }
        if namespace == RustReferenceNamespace::Macro
            && segments.len() == 1
            && (!leading_absolute || leading_absolute_local)
        {
            let resolution =
                walks.resolve_selected_macro_invocation(seeds, file, segments[0], byte)?;
            if resolution != RustMacroInvocationResolution::Unresolved {
                return Ok(match resolution {
                    RustMacroInvocationResolution::Exact(target)
                        if origin_routes.iter().all(|route| {
                            seeds
                                .canonical_identities
                                .get(&route.origin)
                                .is_some_and(|origins| {
                                    !origins.is_empty()
                                        && origins.iter().all(|origin| origin == &target.identity)
                                })
                                || route.origin == target.identity
                        }) =>
                    {
                        RustReferenceResolution::Exact(target.identity)
                    }
                    RustMacroInvocationResolution::Exact(_) => {
                        RustReferenceResolution::Ambiguous(Vec::new())
                    }
                    RustMacroInvocationResolution::Ambiguous(identities) => {
                        RustReferenceResolution::Ambiguous(identities)
                    }
                    RustMacroInvocationResolution::Unresolved => {
                        // Structured candidates exist, but none belongs to this
                        // selected context. Do not fall back to same-package or
                        // name-only macro candidates.
                        RustReferenceResolution::Ambiguous(Vec::new())
                    }
                    RustMacroInvocationResolution::Incomplete(_) => {
                        RustReferenceResolution::Ambiguous(Vec::new())
                    }
                });
            }
        }

        if matches!(
            namespace,
            RustReferenceNamespace::PathPrefix | RustReferenceNamespace::Any
        ) {
            let owned_segments = segments
                .iter()
                .map(|segment| (*segment).to_string())
                .collect::<Vec<_>>();
            for route in walks.resolve_segments(file, &module.package(), &owned_segments)? {
                if !absolute_route_admitted(route.provenance) {
                    continue;
                }
                for identity in &seeds.root_origins {
                    // Iterating the (small) root-origin set instead of every
                    // declaration; membership in `declaration_domains` is
                    // still required, as the old whole-map scan implied.
                    let Some(declared_domains) = walks.declared_domains_of(identity)? else {
                        continue;
                    };
                    let domains = seeds
                        .identity_domains
                        .get(identity)
                        .unwrap_or(&declared_domains);
                    if identity.namespace == RustSymbolNamespace::Module
                        && identity
                            .module
                            .with_suffix(std::slice::from_ref(&identity.name))
                            == route.target_module
                        && domains.iter().any(|domain| domain.contains_module(module))
                    {
                        matches.insert(identity.clone());
                    }
                }
            }
        }
        if segments.len() == 1
            && namespace != RustReferenceNamespace::Macro
            && (!leading_absolute || leading_absolute_local)
        {
            // The old lookup was by name across the workspace and then
            // filtered to this file. Asking the file directly is the same
            // question with the filter applied first (ExecPlan Milestone 2b).
            if !local_import_visible {
                for (identity, declared_domains) in
                    queries.identities_in_file_named(file, segments[0])?
                {
                    let domains = seeds
                        .identity_domains
                        .get(&identity)
                        .unwrap_or(&declared_domains);
                    if identity.module == *module
                        && identity.namespace.accepts(namespace)
                        && domains.iter().any(|domain| domain.contains_module(module))
                        && walks.declaration_owner_visible_to(analyzer, &identity, file, module)?
                    {
                        let declared_conditions = walks
                            .declared_cfg_conditions_of(&identity)?
                            .unwrap_or_else(|| vec![RustCfgCondition::Unknown]);
                        candidate_conditions
                            .entry(identity.clone())
                            .or_insert_with(|| declared_conditions.clone());
                        higher_precedence_conditions
                            .entry(identity.clone())
                            .or_insert(declared_conditions);
                        matches.insert(identity);
                    }
                }
            }
            // Rust glob imports are the lowest-precedence way to introduce a name.
            // Keep a glob candidate only when no explicit import or same-module
            // declaration can be active at the same time. Mutually exclusive cfg
            // arms remain peers so each target can still receive the shared site.
            for (identity, conditions) in &glob_conditions {
                if higher_precedence_conditions.contains_key(identity) {
                    continue;
                }
                let shadowed = higher_precedence_conditions
                    .values()
                    .any(|higher_conditions| {
                        !cfg_conditions_proven_disjoint(higher_conditions, conditions)
                    });
                if shadowed {
                    matches.remove(identity);
                    candidate_conditions.remove(identity);
                }
            }
            if matches.is_empty() {
                let scoped_import =
                    scoped_explicit_import(analyzer, token, file, byte, segments[0])?;
                let identity = match scoped_import {
                    Some(scoped) => {
                        let direct = unique_seed_identity_for_import_targets(
                            analyzer,
                            token,
                            file,
                            seeds,
                            &scoped.targets,
                            &scoped.dependency_roots,
                            namespace,
                            byte,
                        )?;
                        if direct.is_some() {
                            direct
                        } else if let Some(fqn) = scoped.fqn.as_deref() {
                            unique_seed_identity_for_fqn(
                                analyzer,
                                token,
                                file,
                                byte,
                                seeds,
                                fqn,
                                &scoped.dependency_roots,
                                namespace,
                            )?
                        } else {
                            None
                        }
                    }
                    None if walks.has_any_origin_route_for_first_segment(file, segments[0])? => {
                        // A structured import for this name exists, but none
                        // is visible at this byte. The file-wide reference
                        // context cannot restore a function-local import
                        // outside its lexical extent.
                        None
                    }
                    None => match analyzer
                        .reference_context_of(token, file)
                        .resolve_bare(segments[0])
                    {
                        Ok(Some(resolved_fqn)) => unique_seed_identity_for_fqn(
                            analyzer,
                            token,
                            file,
                            byte,
                            seeds,
                            &resolved_fqn,
                            &[],
                            namespace,
                        )?,
                        Ok(None) => None,
                        Err(error) => return Err(error),
                    },
                };
                if let Some(identity) = identity {
                    matches.insert(identity);
                }
            }
        } else if segments.len() > 1 && matches.is_empty() {
            let terminal = segments[segments.len() - 1];
            let prefix = &segments[..segments.len() - 1];
            let package = module.package();
            let owned_prefix = prefix
                .iter()
                .map(|segment| (*segment).to_string())
                .collect::<Vec<_>>();
            let local_namespace_routes = visible_namespace_module_routes(
                analyzer,
                token,
                walks,
                queries,
                file,
                module,
                byte,
                prefix,
                leading_absolute,
            )?;
            if let Some(routes) = local_namespace_routes {
                // The visible binder is authoritative at this byte: an unresolved
                // local namespace must not fall through to a relative module path.
                for resolved in routes {
                    matches.extend(seed_identities_for_resolved_module_route(
                        analyzer, walks, queries, seeds, file, module, &resolved, terminal,
                        namespace,
                    )?);
                }
                return Ok(resolution_of(matches, seeds));
            }
            for resolved in walks.resolve_segments(file, &package, &owned_prefix)? {
                if !absolute_route_admitted(resolved.provenance) {
                    continue;
                }
                matches.extend(seed_identities_for_resolved_module_route(
                    analyzer, walks, queries, seeds, file, module, &resolved, terminal, namespace,
                )?);
            }
            let resolved_modules = if leading_absolute && !leading_absolute_local {
                Vec::new()
            } else if matches!(prefix.first(), Some(&"crate" | &"self" | &"super")) {
                let mut crate_packages = walks
                    .target_roots_of(file)
                    .into_iter()
                    .map(|root| {
                        crate::declarations::rust_package_name_with(
                            analyzer.crate_naming_caches(),
                            &root,
                        )
                    })
                    .collect::<Vec<_>>();
                if crate_packages.is_empty() {
                    crate_packages.push(module.crate_root.clone());
                }
                crate_packages.sort();
                crate_packages.dedup();
                crate_packages
                    .into_iter()
                    .filter_map(|crate_package| {
                        resolve_rust_module_segments_with_crate(&package, &crate_package, prefix)
                            .map(|package| {
                                ModuleKey::new_with(analyzer.crate_naming_caches(), file, &package)
                            })
                    })
                    .collect()
            } else {
                vec![ModuleKey {
                    crate_root: module.crate_root.clone(),
                    components: if leading_absolute {
                        prefix
                            .iter()
                            .map(|segment| (*segment).to_string())
                            .collect()
                    } else {
                        module
                            .components
                            .iter()
                            .cloned()
                            .chain(prefix.iter().map(|segment| (*segment).to_string()))
                            .collect()
                    },
                }]
            };
            let rooted_local_prefix = matches!(prefix.first(), Some(&"crate" | &"self" | &"super"));
            // The one site that genuinely searches by name: the module is
            // resolved but the file that declares the terminal is not known.
            // `identities_named` answers it with the store's indexed short-name
            // lookup plus per-candidate verification (ExecPlan Milestone 2b).
            let named_terminals = if resolved_modules.is_empty() {
                Vec::new()
            } else {
                queries.identities_named(terminal)?
            };
            for resolved in resolved_modules {
                for (identity, declared_domains) in &named_terminals {
                    let domains = seeds
                        .identity_domains
                        .get(identity)
                        .unwrap_or(declared_domains);
                    let same_owner =
                        !rooted_local_prefix || walks.owners_intersect(file, &identity.file)?;
                    if identity.module == resolved
                        && identity.namespace.accepts(namespace)
                        && domains.iter().any(|domain| domain.contains_module(module))
                        && (same_owner || walks.files_may_share_target(file, &identity.file))
                        && walks.declaration_owner_visible_to(analyzer, identity, file, module)?
                    {
                        matches.insert(identity.clone());
                    }
                }
            }
            if matches.is_empty() && !leading_absolute {
                let resolved_fqn = analyzer
                    .reference_context_of(token, file)
                    .resolve_scoped(&prefix.join("::"), terminal)?;
                if let Some(resolved_fqn) = resolved_fqn
                    && let Some(identity) = unique_seed_identity_for_fqn(
                        analyzer,
                        token,
                        file,
                        byte,
                        seeds,
                        &resolved_fqn,
                        &[],
                        namespace,
                    )?
                {
                    // A module-level glob can introduce the first path segment without
                    // creating a named namespace binder (`use crate::types::*;` followed
                    // by `use ast_elements::Target;`). The forward reference context
                    // already resolves that structured path. Consult it only after the
                    // authoritative binder and physical-module routes fail, and still
                    // require the resolved identity to be one of this query's seeds.
                    matches.insert(identity);
                }
            }
        }

        if segments.len() == 1 && namespace != RustReferenceNamespace::Macro {
            // `#[cfg(x)] use path::name;` beside `#[cfg(not(x))] fn name()` is one
            // declaration with two arms, not two competing ones. A seed root whose
            // guard excludes every other candidate is therefore exact.
            let exact_roots = matches
                .iter()
                .filter(|candidate| seeds.root_origins.contains(*candidate))
                .filter(|candidate| {
                    let Some(root_conditions) = candidate_conditions.get(*candidate) else {
                        return false;
                    };
                    matches.iter().all(|other| {
                        other == *candidate
                            || candidate_conditions
                                .get(other)
                                .is_some_and(|other_conditions| {
                                    cfg_conditions_proven_disjoint(
                                        root_conditions,
                                        other_conditions,
                                    )
                                })
                    })
                })
                .cloned()
                .collect::<Vec<_>>();
            if exact_roots.len() == 1 {
                return Ok(RustReferenceResolution::Exact(
                    exact_roots.into_iter().next().unwrap(),
                ));
            }
        }

        Ok(resolution_of(matches, seeds))
    })
}

/// One resolution out of the candidate set: exact only when a single candidate
/// survives and it is one of the seed roots.
fn resolution_of(
    matches: HashSet<RustSymbolIdentity>,
    seeds: &RustBindingSeeds,
) -> RustReferenceResolution {
    let mut matches = matches.into_iter().collect::<Vec<_>>();
    matches.sort_by(|left, right| {
        left.file
            .cmp(&right.file)
            .then_with(|| left.name.cmp(&right.name))
    });
    match matches.len() {
        0 => RustReferenceResolution::Unresolved,
        1 if seeds.root_origins.contains(&matches[0]) => {
            RustReferenceResolution::Exact(matches.remove(0))
        }
        1 => RustReferenceResolution::Unresolved,
        _ => RustReferenceResolution::Ambiguous(matches),
    }
}

pub fn exported_targets_from_files(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    module_files: &[ProjectFile],
    export_name: &str,
) -> Result<BTreeSet<(ProjectFile, String)>, RustCargoRouteError> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        RustUsageWalks::new(analyzer, token)?
            .export_targets_from_files(analyzer, module_files, export_name)?
            .ok_or(RustCargoRouteError::Cancelled)
    })
}

pub fn exported_targets_from_files_while(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    module_files: &[ProjectFile],
    export_name: &str,
    keep_going: &dyn Fn() -> bool,
) -> Result<BTreeSet<(ProjectFile, String)>, RustCargoRouteError> {
    let answer = exported_targets_from_files_answer_while(
        analyzer,
        token,
        module_files,
        export_name,
        keep_going,
    )?;
    if !answer.complete {
        return Err(RustCargoRouteError::Unavailable);
    }
    Ok(answer.value)
}

pub(crate) fn exported_targets_from_files_answer_while(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    module_files: &[ProjectFile],
    export_name: &str,
    keep_going: &dyn Fn() -> bool,
) -> Result<
    crate::graph_support::RustRoutedAnswer<BTreeSet<(ProjectFile, String)>>,
    RustCargoRouteError,
> {
    crate::graph_support::with_usage_read_frame(analyzer, || {
        let walks = RustUsageWalks::new_while(analyzer, token, keep_going)?;
        let answer = walks
            .export_targets_from_files_answer(analyzer, module_files, export_name)?
            .ok_or(RustCargoRouteError::Cancelled)?;
        Ok(answer)
    })
}

#[allow(clippy::too_many_arguments)]
fn unique_seed_identity_for_fqn(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    importer: &ProjectFile,
    byte: usize,
    seeds: &RustBindingSeeds,
    resolved_fqn: &str,
    dependency_roots: &[ProjectFile],
    namespace: RustReferenceNamespace,
) -> Result<Option<RustSymbolIdentity>, RustCargoRouteError> {
    let Some(importer_module) = RustUsageQueries::new(analyzer).module_at_byte(importer, byte)?
    else {
        return Ok(None);
    };
    let importer_module = &importer_module;
    unique_canonical_seed_identity(seeds, |identity| {
        if identity.fq_name() != resolved_fqn || !identity.namespace.accepts(namespace) {
            return Ok(false);
        }
        Ok(seed_identity_admitted_at(
            analyzer,
            token,
            importer,
            byte,
            seeds,
            identity,
            dependency_roots,
        )? && seeds.identity_domains.get(identity).is_none_or(|domains| {
            domains
                .iter()
                .any(|domain| domain.contains_module(importer_module))
        }))
    })
}

fn unique_canonical_seed_identity(
    seeds: &RustBindingSeeds,
    mut eligible: impl FnMut(&RustSymbolIdentity) -> Result<bool, RustCargoRouteError>,
) -> Result<Option<RustSymbolIdentity>, RustCargoRouteError> {
    let mut matches = Vec::new();
    for identity in &seeds.identities {
        if eligible(identity)? {
            matches.extend(
                seeds
                    .canonical_identities
                    .get(identity)
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
        }
    }
    matches.sort_by(|left, right| {
        left.file
            .cmp(&right.file)
            .then_with(|| left.name.cmp(&right.name))
    });
    matches.dedup();
    Ok((matches.len() == 1).then(|| matches.remove(0)))
}

struct ScopedExplicitImport {
    targets: Vec<(ProjectFile, String)>,
    dependency_roots: Vec<ProjectFile>,
    fqn: Option<String>,
}

fn scoped_explicit_import(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    byte: usize,
    name: &str,
) -> crate::graph_support::ReferenceContextResult<Option<ScopedExplicitImport>> {
    let Some(syntax) = analyzer.prepared_syntax(token, file) else {
        return Ok(None);
    };
    // The prepared tree is already in hand; deriving the binders from its
    // source text instead would parse the same file a second time.
    for (scope_start, binder) in
        super::lexical_scope::visible_import_binders_with_scopes_in_tree_with(
            analyzer.lexical_caches(),
            syntax.tree().root_node(),
            syntax.source(),
            byte,
        )
    {
        let Some(binding) = binder.bindings.get(name) else {
            continue;
        };
        let fqn = match binding.kind {
            ImportKind::Named => {
                let imported = binding.imported_name.as_deref().unwrap_or(name);
                resolve_rust_import_package_scoped(
                    analyzer,
                    token,
                    file,
                    syntax.source(),
                    scope_start,
                    &binding.module_specifier,
                )
                .map(|package| package.map(|package| format!("{package}.{imported}")))?
            }
            ImportKind::Namespace => resolve_rust_import_package_scoped(
                analyzer,
                token,
                file,
                syntax.source(),
                scope_start,
                &binding.module_specifier,
            )?,
            ImportKind::Default | ImportKind::CommonJsRequire | ImportKind::Glob => continue,
        };
        let walks = RustUsageWalks::new(analyzer, token)
            .map_err(crate::graph_support::ReferenceContextError::from)?;
        let Some(importer_module) = walks.queries().module_at_byte(file, byte)? else {
            return Ok(None);
        };
        let importer_module = &importer_module;
        let segments = brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path(
            brokk_bifrost_core::analyzer::Language::Rust,
            &binding.module_specifier,
        );
        let route_segments = if binding.kind == ImportKind::Namespace {
            segments
                .get(..segments.len().saturating_sub(1))
                .unwrap_or_default()
        } else {
            segments.as_slice()
        };
        let dependency_roots = walks
            .resolve_segments(file, &importer_module.package(), route_segments)?
            .into_iter()
            .filter(|route| route.provenance == RustRouteProvenance::Dependency)
            .map(|route| route.target_file)
            .collect();
        let targets = crate::graph_support::resolve_imported_export_from_binder_forward(
            analyzer, token, file, &binder, name,
        )?;
        let fqn = if targets.len() == 1 {
            let (target_file, target_name) = &targets[0];
            let target_fqns = analyzer
                .declarations(target_file)
                .into_iter()
                .filter(|unit| unit.identifier() == target_name)
                .map(|unit| unit.fq_name())
                .collect::<BTreeSet<_>>();
            (target_fqns.len() == 1)
                .then(|| target_fqns.into_iter().next())
                .flatten()
                .or(fqn)
        } else {
            fqn
        };
        return Ok(Some(ScopedExplicitImport {
            targets,
            dependency_roots,
            fqn,
        }));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn unique_seed_identity_for_import_targets(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    importer: &ProjectFile,
    seeds: &RustBindingSeeds,
    targets: &[(ProjectFile, String)],
    dependency_roots: &[ProjectFile],
    namespace: RustReferenceNamespace,
    byte: usize,
) -> Result<Option<RustSymbolIdentity>, RustCargoRouteError> {
    let Some(importer_module) = RustUsageQueries::new(analyzer).module_at_byte(importer, byte)?
    else {
        return Ok(None);
    };
    let importer_module = &importer_module;
    let walks = RustUsageWalks::new(analyzer, token)?;
    unique_canonical_seed_identity(seeds, |identity| {
        if !identity.namespace.accepts(namespace)
            || !targets
                .iter()
                .any(|(file, name)| identity.file == *file && identity.name == *name)
        {
            return Ok(false);
        }
        // The visible forward binder already returned a query root as
        // an exact target. Auxiliary Cargo and inferred-module domains
        // still constrain propagated aliases, but must not veto that
        // authoritative root for workspace or custom-target layouts.
        let mut root_admitted = false;
        if seeds.root_origins.contains(identity) {
            let mut visible_root = false;
            for identities in seeds.root_identities.values() {
                if identities.contains(identity)
                    && walks.identity_visible_at(analyzer, identity, importer, byte)?
                {
                    visible_root = true;
                    break;
                }
            }
            let same_owner =
                identity.file == *importer || walks.owners_intersect(importer, &identity.file)?;
            let related_target = dependency_roots
                .iter()
                .any(|root| walks.files_may_share_target(root, &identity.file))
                || walks.files_may_share_target(importer, &identity.file);
            root_admitted = visible_root && (same_owner || related_target);
        }
        if root_admitted {
            return Ok(true);
        }
        Ok(seed_identity_admitted_at(
            analyzer,
            token,
            importer,
            byte,
            seeds,
            identity,
            dependency_roots,
        )? && seeds.identity_domains.get(identity).is_none_or(|domains| {
            domains
                .iter()
                .any(|domain| domain.contains_module(importer_module))
        }))
    })
}

fn seed_identity_admitted_at(
    analyzer: &dyn RustFactSource,
    token: QueryToken<'_>,
    importer: &ProjectFile,
    byte: usize,
    seeds: &RustBindingSeeds,
    identity: &RustSymbolIdentity,
    dependency_roots: &[ProjectFile],
) -> Result<bool, RustCargoRouteError> {
    if seeds
        .canonical_identities
        .get(identity)
        .is_some_and(|origins| origins.iter().any(|origin| origin != identity))
    {
        // A propagated alias is already backed by an exact structured import
        // edge. It may legitimately cross Cargo targets, as facade re-exports
        // do, while its domain still controls visibility at the use site.
        return Ok(true);
    }

    let walks = RustUsageWalks::new(analyzer, token)?;
    for root in dependency_roots {
        if walks.owners_intersect(root, &identity.file)?
            || walks.files_may_share_target(root, &identity.file)
        {
            return Ok(true);
        }
    }

    for identities in seeds.root_identities.values() {
        if !identities.contains(identity)
            || !walks.identity_visible_at(analyzer, identity, importer, byte)?
        {
            continue;
        }
        if walks.owners_intersect(importer, &identity.file)?
            || walks.file_may_reference_target_of(importer, &identity.file)
            || walks.files_may_share_target(importer, &identity.file)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn imported_identity_domain(
    target: &RustSymbolIdentity,
    target_domain: &Domain,
    edge: &RustImportEdge,
) -> Option<Domain> {
    if target.namespace == RustSymbolNamespace::Macro
        && target.file == edge.importer
        && target.module == edge.importer_module
        && matches!(target_domain, Domain::Module(module) if module == &target.module)
        && matches!(&edge.kind, RustImportEdgeKind::Named { .. })
    {
        // A module commonly gives a local `macro_rules!` definition a stable
        // path with `pub(crate) use name;`. That declaration creates a new
        // macro-namespace binding in the owning module, so its visibility is
        // the import's visibility rather than the definition's lexical extent.
        // Rust does not permit a private macro to become externally public;
        // retain crate scope when the syntax says plain `pub use`.
        return Some(match &edge.domain {
            Domain::Public => Domain::Crate(target.module.crate_root.clone()),
            domain => domain.clone(),
        });
    }
    target_domain.intersect(&edge.domain)
}

pub fn edge_target_matches_exact_module(edge: &RustImportEdge, crate_root_package: &str) -> bool {
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    edge_target_matches_exact_module_with(&caches, edge, crate_root_package)
}

pub fn edge_target_matches_exact_module_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    edge: &RustImportEdge,
    crate_root_package: &str,
) -> bool {
    ModuleKey::with_crate_root(
        crate_root_package,
        &crate::declarations::rust_package_name_with(caches, &edge.target_file),
    ) == edge.target_module
}

#[cfg(test)]
mod unnamed_guard_tests {
    use brokk_bifrost_test_macros::hardwon;

    use super::{
        HashSet, ModuleKey, ProjectFile, RustBindingSeeds, RustCfgCondition, RustImportExtent,
        RustMacroInvocationCandidate, RustMacroInvocationResolution, RustMacroInvocationRoute,
        RustMacroInvocationTarget, RustMacroScopeKey, RustRouteProvenance, RustSymbolIdentity,
        RustSymbolNamespace, combine_rust_cfg_conditions,
    };
    use std::collections::BTreeSet;

    #[test]
    #[hardwon(
        "#3080+75d44cf79d6d: contradictory cfg guards must not prove unnamed-import visibility"
    )]
    fn guard_conjunction_rejects_internal_and_cross_set_contradictions() {
        let yes = RustCfgCondition::Atom("feature = a".into());
        let no = RustCfgCondition::NotAtom("feature = a".into());
        assert!(combine_rust_cfg_conditions(&[yes.clone(), no.clone()], &[]).is_none());
        assert!(combine_rust_cfg_conditions(&[], &[yes.clone(), no.clone()]).is_none());
        assert!(combine_rust_cfg_conditions(std::slice::from_ref(&yes), &[no]).is_none());
        assert_eq!(
            combine_rust_cfg_conditions(&[yes.clone(), yes.clone()], std::slice::from_ref(&yes)),
            Some(vec![yes])
        );
    }

    fn macro_candidate(
        name: &str,
        crate_name: &str,
        provenance: RustRouteProvenance,
    ) -> RustMacroInvocationCandidate {
        let root = tempfile::tempdir().expect("temporary root");
        let file = ProjectFile::new(root.path().to_path_buf(), "lib.rs");
        let identity = RustSymbolIdentity {
            module: ModuleKey::new(&file, crate_name),
            file: file.clone(),
            name: name.into(),
            namespace: RustSymbolNamespace::Macro,
        };
        RustMacroInvocationCandidate {
            identity,
            route: RustMacroInvocationRoute::MacroUseExternCrate {
                crate_root: file.clone(),
                importer_module: ModuleKey::new(&file, ""),
                extent: RustImportExtent::Module { start: 0, end: 100 },
            },
            provenance,
        }
    }

    fn empty_seeds() -> RustBindingSeeds {
        RustBindingSeeds {
            roots: BTreeSet::new(),
            root_origins: HashSet::default(),
            root_identities: super::HashMap::default(),
            canonical_identities: super::HashMap::default(),
            identities: HashSet::default(),
            identity_domains: super::HashMap::default(),
            edges_by_importer: super::HashMap::default(),
            verified_importers: HashSet::default(),
            unnamed_visibility: Vec::new(),
        }
    }

    #[test]
    #[hardwon("#3363: only a selected macro route may produce an exact invocation target")]
    fn selected_macro_use_route_is_exact_but_unselected_is_unresolved() {
        let target = macro_candidate("target", "target-crate", RustRouteProvenance::Dependency);
        let other = macro_candidate("other", "other-crate", RustRouteProvenance::Dependency);
        let mut seeds = empty_seeds();
        seeds.root_origins.insert(target.identity.clone());

        assert_eq!(
            seeds.resolve_macro_invocation_targets(std::slice::from_ref(&target)),
            RustMacroInvocationResolution::Exact(RustMacroInvocationTarget {
                identity: target.identity.clone(),
                route: target.route.clone(),
                provenance: RustRouteProvenance::Dependency,
            }),
        );
        assert_eq!(
            seeds.resolve_macro_invocation_targets(std::slice::from_ref(&other)),
            RustMacroInvocationResolution::Unresolved,
        );
    }

    #[test]
    #[hardwon("#3363: distinct selected macro targets must remain ambiguous")]
    fn two_selected_macro_routes_remain_ambiguous() {
        let left = macro_candidate("target", "left", RustRouteProvenance::Dependency);
        let right = macro_candidate("target", "right", RustRouteProvenance::Dependency);
        let mut seeds = empty_seeds();
        seeds.root_origins.insert(left.identity.clone());
        seeds.root_origins.insert(right.identity.clone());

        let candidates = [left.clone(), right.clone()];
        let mut expected = vec![left.identity, right.identity];
        expected.sort_by(|left, right| left.file.cmp(&right.file));
        assert_eq!(
            seeds.resolve_macro_invocation_targets(&candidates),
            RustMacroInvocationResolution::Ambiguous(expected),
        );
    }

    #[test]
    #[hardwon("#3363: an unselected visible macro must block selected-prelude exactness")]
    fn an_unselected_visible_macro_prevents_selected_prelude_exactness() {
        let prelude = macro_candidate("vec", "std", RustRouteProvenance::CurrentLibrary);
        let local = macro_candidate("vec", "consumer", RustRouteProvenance::Local);
        let mut seeds = empty_seeds();
        seeds.root_origins.insert(prelude.identity.clone());

        assert_eq!(
            seeds.resolve_macro_invocation_targets(&[prelude, local]),
            RustMacroInvocationResolution::Unresolved,
        );
    }

    #[test]
    fn a_selected_visible_macro_shadows_a_selected_prelude_macro() {
        let mut prelude = macro_candidate("format", "std", RustRouteProvenance::CurrentLibrary);
        prelude.route = RustMacroInvocationRoute::SelectedPrelude;
        let mut local = macro_candidate("format", "consumer", RustRouteProvenance::Local);
        local.route = RustMacroInvocationRoute::LocalModule {
            scope: RustMacroScopeKey {
                file: local.identity.file.clone(),
                module: local.identity.module.clone(),
            },
        };
        let mut seeds = empty_seeds();
        seeds.root_origins.insert(prelude.identity.clone());
        seeds.root_origins.insert(local.identity.clone());

        assert_eq!(
            seeds.resolve_macro_invocation_targets(&[prelude, local.clone()]),
            RustMacroInvocationResolution::Exact(RustMacroInvocationTarget {
                identity: local.identity,
                route: local.route,
                provenance: RustRouteProvenance::Local,
            }),
        );
    }

    #[test]
    #[hardwon("#15837: a possible macro-use import dropped the prelude alternative")]
    fn possible_macro_use_keeps_the_selected_prelude_candidate() {
        let mut prelude = macro_candidate("assert", "std", RustRouteProvenance::CurrentLibrary);
        prelude.route = RustMacroInvocationRoute::SelectedPrelude;
        let mut child = macro_candidate("assert", "consumer", RustRouteProvenance::Local);
        let scope = RustMacroScopeKey {
            file: child.identity.file.clone(),
            module: child.identity.module.clone(),
        };
        child.route = RustMacroInvocationRoute::PossibleMacroUseModule {
            declaration_start: 0,
            visibility_start: 1,
            parent: scope.clone(),
            child: scope,
        };
        let mut seeds = empty_seeds();
        seeds.root_origins.insert(prelude.identity.clone());
        seeds.root_origins.insert(child.identity.clone());
        let RustMacroInvocationResolution::Ambiguous(actual) =
            seeds.resolve_macro_invocation_targets(&[prelude.clone(), child.clone()])
        else {
            panic!("the possible import must remain ambiguous");
        };
        assert_eq!(actual.len(), 2, "{actual:?}");
        assert!(actual.contains(&prelude.identity));
        assert!(actual.contains(&child.identity));
    }
}

#[cfg(test)]
mod visibility_domain_properties {
    use super::{Domain, ModuleKey};
    use std::collections::BTreeSet;

    #[test]
    fn finite_module_universe_obeys_visibility_set_algebra_and_identity_round_trips() {
        // Contract: Public includes both crates; Crate includes that crate's root
        // and every module; Module(m) includes m and its descendants, never its
        // ancestors, siblings, or a module in another crate. None is the empty
        // intersection. These domains describe access regions, not whether an
        // item's full path is reachable through its enclosing declarations.
        // Exhaust every domain triple instead of randomly sampling this small
        // universe. The hand-authored descendant sets below are the oracle;
        // neither contains nor a component-prefix test builds the expected sets.
        let roots = ["alpha", "alpha_tools"];
        let paths: &[&[&str]] = &[
            &[],
            &["a"],
            &["a", "inner"],
            &["a", "inner", "deep"],
            &["a", "side"],
            &["ab"],
            &["\u{6a21}\u{5757}"],
            &["\u{6a21}\u{5757}", "inner"],
        ];
        let packages = [
            "",
            "a",
            "a.inner",
            "a.inner.deep",
            "a.side",
            "ab",
            "\u{6a21}\u{5757}",
            "\u{6a21}\u{5757}.inner",
        ];
        let parents = [
            None,
            Some(0),
            Some(1),
            Some(2),
            Some(1),
            Some(0),
            Some(0),
            Some(6),
        ];
        let descendants: &[&[usize]] = &[
            &[0, 1, 2, 3, 4, 5, 6, 7],
            &[1, 2, 3, 4],
            &[2, 3],
            &[3],
            &[4],
            &[5],
            &[6, 7],
            &[7],
        ];
        let modules: Vec<_> = roots
            .iter()
            .flat_map(|root| {
                paths.iter().map(move |path| ModuleKey {
                    crate_root: (*root).to_owned(),
                    components: path.iter().map(|name| (*name).to_owned()).collect(),
                })
            })
            .collect();
        let mut domains = vec![(Domain::Public, (0..modules.len()).collect::<BTreeSet<_>>())];
        for (crate_index, root) in roots.iter().enumerate() {
            let offset = crate_index * paths.len();
            domains.push((
                Domain::Crate((*root).to_owned()),
                (offset..offset + paths.len()).collect(),
            ));
            for (local_index, module) in modules[offset..offset + paths.len()].iter().enumerate() {
                let members: BTreeSet<_> = descendants[local_index]
                    .iter()
                    .map(|index| offset + index)
                    .collect();
                for (candidate_index, candidate) in modules.iter().enumerate() {
                    assert_eq!(
                        module.contains(candidate),
                        members.contains(&candidate_index),
                        "module={module:?}, candidate={candidate:?}"
                    );
                }
                domains.push((Domain::Module(module.clone()), members));

                let package = if local_index == 0 {
                    (*root).to_owned()
                } else {
                    format!("{root}.{}", packages[local_index])
                };
                assert_eq!(module.package(), package);
                assert_eq!(ModuleKey::with_crate_root(root, &package), *module);
                assert_eq!(
                    module.parent(),
                    parents[local_index].map(|index| modules[offset + index].clone())
                );
                if let Some(parent_index) = parents[local_index] {
                    let suffix = [paths[local_index].last().unwrap().to_string()];
                    assert_eq!(modules[offset + parent_index].with_suffix(&suffix), *module);
                }
                // All split positions include empty suffix and multi-component
                // suffixes, independently of parent()'s one-component removal.
                for split in 0..=module.components.len() {
                    let prefix = ModuleKey {
                        crate_root: (*root).to_owned(),
                        components: module.components[..split].to_vec(),
                    };
                    assert_eq!(prefix.with_suffix(&module.components[split..]), *module);
                }
            }
        }
        // Translate an actual result by identity lookup in the independently
        // tabulated model, never by calling production membership logic.
        let members_of = |domain: Option<&Domain>| -> BTreeSet<usize> {
            match domain {
                None => BTreeSet::new(),
                Some(domain) => domains
                    .iter()
                    .find(|(key, _)| key == domain)
                    .expect("intersection must return a domain in this closed universe")
                    .1
                    .clone(),
            }
        };
        for (a, a_members) in &domains {
            for (index, module) in modules.iter().enumerate() {
                assert_eq!(
                    a.contains_module(module),
                    a_members.contains(&index),
                    "domain={a:?}, module={module:?}"
                );
            }
            assert_eq!(a.intersect(a), Some(a.clone()), "idempotence: {a:?}");
            for (b, b_members) in &domains {
                let ab = a.intersect(b);
                assert_eq!(
                    members_of(ab.as_ref()),
                    a_members.intersection(b_members).copied().collect(),
                    "intersection: {a:?}, {b:?}"
                );
                assert_eq!(ab, b.intersect(a), "commutativity: {a:?}, {b:?}");
                for (c, c_members) in &domains {
                    let left = ab.as_ref().and_then(|domain| domain.intersect(c));
                    let right = b.intersect(c).and_then(|domain| a.intersect(&domain));
                    assert_eq!(left, right, "associativity: {a:?}, {b:?}, {c:?}");
                    let expected = a_members
                        .intersection(b_members)
                        .copied()
                        .collect::<BTreeSet<_>>()
                        .intersection(c_members)
                        .copied()
                        .collect();
                    assert_eq!(
                        members_of(left.as_ref()),
                        expected,
                        "triple intersection: {a:?}, {b:?}, {c:?}"
                    );
                }
            }
        }
    }
}
