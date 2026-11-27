//! Query-time composition over the persisted per-file Rust usage facts.
//!
//! This is the read side of the persisted Rust usage tables. `RustUsageQueries`
//! answers from rows: the file's own
//! facts for a per-file question, and one indexed lookup plus per-candidate
//! verification for a name question.
//!
//! Two contracts govern everything here:
//!
//! An inverted lookup returns CANDIDATES, never answers. "This file mentions
//! the name `foo`" is all `rust_identifier_occurrences` claims; deciding
//! whether that mention is a usage of a particular declaration is the caller's
//! verification step. IntelliJ states the same contract on `IdIndex`, where it
//! is forced by hash collisions; here it is forced by the fact that a name is
//! not an identity.
//!
//! Nothing persisted is path-derived, because blob rows are content-keyed and
//! two byte-identical files share one row set. The stored module names are
//! relative to each file's own root, and this module composes them with the
//! live file's package name on the way out. That composition is the only place
//! a path enters, and it is why `facts_of` takes a `ProjectFile` rather than an
//! `Oid`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::Arc;

use git2::Oid;

use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};

use crate::graph_support::{RustCargoRouteError, RustFactSource};

use crate::imports::{RustImportBindingName, RustVisibility};
use crate::lexical_scope::RustCfgCondition;
use crate::usage::{
    Domain, ModuleKey, RustImportExtent, RustPathIdentity, RustSymbolIdentity, RustSymbolNamespace,
    direct_import_scope_for_module_with_identity, rust_file_is_actual_crate_root_with,
};
use brokk_bifrost_core::analyzer::rust_facts::{
    RustExportFact, RustImportTargetFact, RustUsageFacts,
};

/// One `use` binding of one file, with its module names composed against the
/// live path and its lexical reach in the shape the usage graph consumes.
///
/// This is the persisted canonical `rust_import_targets` row plus that live
/// placement composition. The route segments are already stored structurally;
/// no rendered import snippet or source re-parsing is needed to reconstruct the
/// binding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct RustImportBinding {
    /// The canonical route segments. For a glob this is the complete module
    /// path; for a named import it is the qualifier followed by the imported
    /// name.
    pub path: Vec<String>,
    /// The semantic local binding. Globs and explicit underscore aliases do
    /// not introduce a referenceable local name.
    pub local_name: RustImportBindingName<'static>,
    /// True for `extern crate name as alias;`: it binds a namespace and nothing
    /// in the current module's own namespace.
    pub is_extern_crate: bool,
    /// Whether this extern-crate binding imports exported macros into the
    /// owning crate's macro-use prelude.
    pub is_macro_use: bool,
    /// Possible `#[macro_use]` scope for an `extern crate` binding (#14875).
    pub macro_use_scope: brokk_bifrost_core::analyzer::rust_facts::RustExternMacroUseScope,
    pub visibility: RustVisibility,
    /// The `#[cfg(...)]` predicate the `use` was written under.
    pub cfg_condition: RustCfgCondition,
    /// The enclosing module as a dotted package name, composed with the live
    /// file's package.
    pub owner_module: String,
    pub importer_module: ModuleKey,
    pub extent: RustImportExtent,
}

/// Every symbol identity one file introduces, with the visibility domain each
/// identity carries.
///
/// A query-time per-file product: canonical source properties are combined
/// with mounted declarations, structural parents, and the selected Cargo root
/// through [`rust_declaration_facts`]. Cargo placement is not a source fact.
#[derive(Debug, Default)]
pub struct RustDeclarationFacts {
    pub charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    /// Declaration -> the identity it introduces, in declaration order. A
    /// declaration whose visibility does not resolve to a domain still appears
    /// here; it simply contributes no entry to `domains`.
    pub identities: Vec<(CodeUnit, RustSymbolIdentity)>,
    /// Tuple-struct and unit-struct constructors, which bind a
    /// value-namespace identity of the declaration's own name under the
    /// constructor's (possibly narrower) visibility.
    pub value_constructors: Vec<(CodeUnit, RustSymbolIdentity)>,
    /// `mod name` declarations of this file, as (declared module, domain).
    pub declared_module_domains: Vec<(ModuleKey, Domain)>,
    /// Identity -> the domains it was declared with, grouped in first-appearance
    /// order. Two declarations can share one identity (a `#[cfg]`-duplicated
    /// item, say), so the value is a list rather than a single domain.
    pub domains: Vec<(RustSymbolIdentity, Vec<Domain>)>,
    // Each identity in domains belongs to this file and occurs exactly once.
    pub(crate) domains_by_module_name: HashMap<ModuleKey, DeclarationDomainsByNamespace>,
    /// Identity -> the `#[cfg(...)]` predicate each declaration of it was
    /// written under, grouped the same way. This is what lets a reference see
    /// a `#[cfg(not(x))]` local declaration and a `#[cfg(x)]` import of the
    /// same name as alternatives rather than as an ambiguity (#1377).
    ///
    /// Read from canonical source-declaration properties. Distinct source
    /// declarations retain their predicates even when they share a CodeUnit.
    pub cfg_conditions: Vec<(RustSymbolIdentity, Vec<RustCfgCondition>)>,
    /// Identity -> the exact declaration occurrences that contributed a
    /// visibility domain and its cfg guard. This paired view avoids assuming
    /// that the separately grouped `domains` and `cfg_conditions` vectors
    /// still have positional alignment after declarations without a domain
    /// are filtered out.
    pub domain_cfg_occurrences: Vec<(RustSymbolIdentity, Vec<(Domain, RustCfgCondition)>)>,
}

pub(crate) type DeclarationDomainsByNamespace =
    HashMap<RustSymbolNamespace, HashMap<String, usize>>;

impl RustDeclarationFacts {
    pub(crate) fn domains_at_name(
        &self,
        module: &ModuleKey,
        namespace: RustSymbolNamespace,
        name: &str,
    ) -> Option<&(RustSymbolIdentity, Vec<Domain>)> {
        let index = *self
            .domains_by_module_name
            .get(module)?
            .get(&namespace)?
            .get(name)?;
        Some(&self.domains[index])
    }
}

impl brokk_bifrost_core::retention_budget::SelfCharged for RustDeclarationFacts {
    fn allocation_charge(&self) -> &brokk_bifrost_core::retention_budget::AllocationCharge {
        &self.charge
    }
}

/// Derive one file's declaration facts.
///
/// `declarations` is passed in because the caller already holds the file's
/// declaration set. Visibility, cfg, and constructor restrictions come from
/// the same generation's canonical source-declaration publication.
///
/// `Ok(None)` only when `keep_going` asked to stop. A missing canonical Cargo
/// route is returned as `Err` so it cannot be cached as an empty fact set.
pub fn rust_declaration_facts(
    analyzer: &dyn RustFactSource,
    file: &ProjectFile,
    declarations: &BTreeSet<CodeUnit>,
    keep_going: &impl Fn() -> bool,
) -> Result<Option<RustDeclarationFacts>, RustCargoRouteError> {
    let properties = match analyzer.declaration_source_properties(file, keep_going) {
        Ok(properties) => properties,
        Err(RustCargoRouteError::Cancelled) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut facts = RustDeclarationFacts::default();
    let mut ordered_domains = Vec::new();
    let mut ordered_cfg_conditions = Vec::new();
    let mut ordered_domain_cfg_occurrences = Vec::new();
    let is_actual_crate_root = rust_file_is_actual_crate_root_with(analyzer, file)?;
    let physical_path = RustPathIdentity::of_with(analyzer.crate_naming_caches(), file);
    let parents = if declarations.is_empty() {
        None
    } else {
        match analyzer.structural_parents_in_file(file, declarations, keep_going) {
            Ok(parents) => parents,
            Err(RustCargoRouteError::Cancelled) => return Ok(None),
            Err(error) => return Err(error),
        }
    };
    for declaration in declarations {
        if !keep_going() {
            return Ok(None);
        }
        let mounted_path =
            declaration
                .rust_placement_crate_root()
                .map(|crate_root| RustPathIdentity {
                    package: declaration.package_name().to_owned(),
                    crate_root_package: crate_root.display_native(
                        brokk_bifrost_core::analyzer::Language::Rust,
                        brokk_bifrost_core::analyzer::fq_name::segment_interner(),
                    ),
                });
        let path = mounted_path.as_ref().unwrap_or(&physical_path);
        let module_key =
            |package: &str| ModuleKey::with_crate_root(&path.crate_root_package, package);
        let (owner, declared_module) = if declaration.is_module() {
            let declared = module_key(&declaration.fq_name());
            let owner = declared
                .parent()
                .unwrap_or_else(|| module_key(&path.package));
            (owner, Some(declared))
        } else {
            let fallback;
            let parent = match &parents {
                Some(parents) if declaration.source() == file => parents.get(declaration),
                _ => {
                    fallback = analyzer.structural_parent_of(declaration);
                    fallback.as_ref()
                }
            };
            let owner = match parent {
                None => module_key(&path.package),
                Some(parent) if parent.is_module() => module_key(&parent.fq_name()),
                Some(_) => continue,
            };
            (owner, None)
        };
        let Some(namespace) = RustSymbolNamespace::of(declaration) else {
            continue;
        };
        let declaration_properties = properties
            .get(&declaration.physical_declaration_key())
            .ok_or(RustCargoRouteError::Unavailable)?;
        let identity = RustSymbolIdentity {
            file: file.clone(),
            module: owner.clone(),
            name: declaration.identifier().to_string(),
            namespace,
        };
        facts
            .identities
            .push((declaration.clone(), identity.clone()));
        let macro_export = namespace == RustSymbolNamespace::Macro
            && crate::graph_support::is_rust_macro_export_declaration(analyzer, declaration)?;
        let owner_package = owner.package();
        let domain_for = |visibility: &RustVisibility| {
            direct_import_scope_for_module_with_identity(
                &owner_package,
                visibility.clone(),
                mounted_path.is_none() && is_actual_crate_root,
                path,
            )
        };
        let mut has_value_constructor = false;
        for property in declaration_properties {
            if !keep_going() {
                return Ok(None);
            }
            ordered_cfg_conditions.push((identity.clone(), property.cfg_condition.clone()));
            let declaration_domain = if macro_export {
                Some(Domain::Public)
            } else {
                domain_for(&property.visibility)
            };
            let Some(domain) = declaration_domain else {
                continue;
            };
            if let Some(declared_module) = &declared_module {
                facts
                    .declared_module_domains
                    .push((declared_module.clone(), domain.clone()));
            }
            ordered_domain_cfg_occurrences.push((
                identity.clone(),
                domain.clone(),
                property.cfg_condition.clone(),
            ));
            ordered_domains.push((identity.clone(), domain));
            if let Some(constructor) = &property.value_constructor {
                let constructor_domain = std::iter::once(&property.visibility)
                    .chain(constructor.field_visibilities.iter())
                    .chain(constructor.non_exhaustive.then_some(&RustVisibility::Crate))
                    .map(domain_for)
                    .try_fold(Domain::Public, |effective, domain| {
                        effective.intersect(&domain?)
                    });
                if let Some(domain) = constructor_domain {
                    let constructor_identity = RustSymbolIdentity {
                        namespace: RustSymbolNamespace::Value,
                        ..identity.clone()
                    };
                    ordered_domain_cfg_occurrences.push((
                        constructor_identity.clone(),
                        domain.clone(),
                        property.cfg_condition.clone(),
                    ));
                    ordered_domains.push((constructor_identity.clone(), domain));
                    if !has_value_constructor {
                        facts
                            .value_constructors
                            .push((declaration.clone(), constructor_identity));
                        has_value_constructor = true;
                    }
                }
            }
        }
    }
    let Some(domains) = group_declaration_alternatives(ordered_domains, keep_going) else {
        return Ok(None);
    };
    let Some(cfg_conditions) = group_declaration_alternatives(ordered_cfg_conditions, keep_going)
    else {
        return Ok(None);
    };
    for (index, (identity, _)) in domains.iter().enumerate() {
        if !keep_going() {
            return Ok(None);
        }
        let previous = facts
            .domains_by_module_name
            .entry(identity.module.clone())
            .or_default()
            .entry(identity.namespace)
            .or_default()
            .insert(identity.name.clone(), index);
        debug_assert!(previous.is_none());
    }
    facts.domains = domains;
    facts.cfg_conditions = cfg_conditions;
    let ordered_domain_cfg_occurrences = ordered_domain_cfg_occurrences
        .into_iter()
        .map(|(identity, domain, condition)| (identity, (domain, condition)))
        .collect();
    let Some(domain_cfg_occurrences) =
        group_declaration_alternatives(ordered_domain_cfg_occurrences, keep_going)
    else {
        return Ok(None);
    };
    facts.domain_cfg_occurrences = domain_cfg_occurrences;
    Ok(Some(facts))
}

fn group_declaration_alternatives<T>(
    values: Vec<(RustSymbolIdentity, T)>,
    keep_going: &impl Fn() -> bool,
) -> Option<Vec<(RustSymbolIdentity, Vec<T>)>> {
    let mut indices = HashMap::default();
    let mut groups: Vec<(RustSymbolIdentity, Vec<T>)> = Vec::new();
    for (identity, value) in values {
        if !keep_going() {
            return None;
        }
        let index = *indices.entry(identity.clone()).or_insert_with(|| {
            let index = groups.len();
            groups.push((identity, Vec::new()));
            index
        });
        groups[index].1.push(value);
    }
    Some(groups)
}

/// A query-scoped view over the store, borrowing the analyzer for its store
/// handle, its live path mapping, and its bounded per-file fact cache.
pub struct RustUsageQueries<'a> {
    analyzer: &'a dyn RustFactSource,
    path_identities: RefCell<HashMap<ProjectFile, Arc<RustPathIdentity>>>,
    path_identity_computations: Cell<u64>,
    import_bindings: RefCell<HashMap<ProjectFile, Arc<Vec<RustImportBinding>>>>,
    import_binding_computations: Cell<u64>,
}

/// The query surface every Rust usage answer reads through: `usage.rs` for
/// `module_at_byte`, `graph_support.rs` for the re-export half of
/// `export_index_of_declarations`, and `usage_walks.rs` for everything
/// cross-file.
impl<'a> RustUsageQueries<'a> {
    pub fn new(analyzer: &'a dyn RustFactSource) -> Self {
        Self {
            analyzer,
            path_identities: RefCell::new(HashMap::default()),
            path_identity_computations: Cell::new(0),
            import_bindings: RefCell::new(HashMap::default()),
            import_binding_computations: Cell::new(0),
        }
    }

    /// The path-derived package and crate root for `file`, memoized for this
    /// query. Both values walk Cargo manifest ancestors on a cold lookup, and
    /// alias and import fixed points ask for them repeatedly while recomputing
    /// the same file's routes.
    pub fn path_identity_of(&self, file: &ProjectFile) -> Arc<RustPathIdentity> {
        if let Some(cached) = self.path_identities.borrow().get(file).cloned() {
            return cached;
        }
        let identity = Arc::new(RustPathIdentity::of_with(
            self.analyzer.crate_naming_caches(),
            file,
        ));
        self.path_identity_computations
            .set(self.path_identity_computations.get() + 1);
        self.path_identities
            .borrow_mut()
            .insert(file.clone(), Arc::clone(&identity));
        identity
    }

    /// Number of live files whose path-derived package identity this query
    /// has classified. Repeated fixed-point rounds should count each once.
    pub fn path_identity_computations(&self) -> u64 {
        self.path_identity_computations.get()
    }

    /// Compose a module key using the path identity already memoized for this
    /// query. The canonical constructor remains available for cold callers;
    /// usage walks should use this form on their fixed-point and edge paths.
    pub fn module_key_of(&self, file: &ProjectFile, module: &str) -> ModuleKey {
        let identity = self.path_identity_of(file);
        ModuleKey::with_crate_root(&identity.crate_root_package, module)
    }

    /// Every persisted fact for `file`, memoized per `(generation, blob)`.
    ///
    /// `Ok(None)` when the file has no live blob. A live blob whose Rust fact
    /// publication is missing or incomplete is an explicit unavailable error,
    /// not a successful no-facts answer.
    pub fn facts_of(
        &self,
        file: &ProjectFile,
    ) -> Result<
        Option<Arc<brokk_bifrost_core::retention_budget::Accounted<RustUsageFacts>>>,
        RustCargoRouteError,
    > {
        let Some(oid) = self.oid_of(file) else {
            return Ok(None);
        };
        self.analyzer.rust_usage_facts_of_blob(oid).map(Some)
    }

    fn oid_of(&self, file: &ProjectFile) -> Option<Oid> {
        self.analyzer.live_blobs().oid_for_path(file)
    }

    /// One file's declaration identities and their domains, memoized.
    pub fn declaration_facts_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<RustDeclarationFacts>, RustCargoRouteError> {
        self.analyzer.rust_declaration_facts_of(file)
    }

    /// The identities `file` declares under `name`, with their domains.
    ///
    /// A per-file question despite looking like a name search: the caller
    /// already knows which file it means, so no inverted lookup is involved.
    pub fn identities_in_file_named(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> Result<Vec<(RustSymbolIdentity, Vec<Domain>)>, RustCargoRouteError> {
        Ok(self
            .declaration_facts_of(file)?
            .domains
            .iter()
            .filter(|(identity, _)| identity.name == name)
            .cloned()
            .collect())
    }

    /// Every declaration identity in the workspace named `name`, with its
    /// domains.
    ///
    /// Candidate lookup plus verification, replacing the v1 index's
    /// `identities_by_name` map. `lookup_candidates_by_identifier` is the
    /// store's indexed short-name lookup over `code_units`, so the candidate
    /// set is the handful of files that declare this identifier rather than
    /// the workspace; each candidate is then verified against its own
    /// declaration facts, which decide whether an identity of that name really
    /// exists there and what visibility it carries. A candidate whose only
    /// declaration of `name` has no resolvable domain contributes nothing,
    /// exactly as it contributed no `declaration_domains` key in v1.
    pub fn identities_named(
        &self,
        name: &str,
    ) -> Result<Vec<(RustSymbolIdentity, Vec<Domain>)>, RustCargoRouteError> {
        let mut candidates: Vec<ProjectFile> = self
            .analyzer
            .lookup_candidates_by_identifier(name)
            .into_iter()
            .map(|declaration| declaration.source().clone())
            .filter(|file| self.analyzer.is_analyzed(file))
            .collect();
        candidates.sort();
        candidates.dedup();
        let mut identities = Vec::new();
        for file in &candidates {
            identities.extend(self.identities_in_file_named(file, name)?);
        }
        Ok(identities)
    }

    /// The modules `file` introduces, as `(module, start_byte, end_byte)` with
    /// the file's package composed in.
    ///
    /// Only extents whose body is in this file are returned, because the
    /// question this answers is "which module encloses a byte of this file".
    /// A `mod name;` declaration has no body here; resolving it to another file
    /// is a separate, cross-file question.
    pub fn module_extents_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<(ModuleKey, usize, usize)>, RustCargoRouteError> {
        let Some(facts) = self.facts_of(file)? else {
            return Ok(Vec::new());
        };
        let identity = self.path_identity_of(file);
        let package = &identity.package;
        Ok(facts
            .modules
            .iter()
            .filter(|module| module.is_inline)
            .map(|module| {
                (
                    ModuleKey::with_crate_root(
                        &identity.crate_root_package,
                        &compose_module(package, &module.module_name),
                    ),
                    module.start_byte,
                    module.end_byte,
                )
            })
            .collect())
    }

    /// The narrowest module of `file` whose body contains `byte`.
    pub fn module_at_byte(
        &self,
        file: &ProjectFile,
        byte: usize,
    ) -> Result<Option<ModuleKey>, RustCargoRouteError> {
        Ok(self
            .module_extents_of(file)?
            .into_iter()
            .filter(|(_, start, end)| *start <= byte && byte < *end)
            .min_by_key(|(_, start, end)| end.saturating_sub(*start))
            .map(|(module, _, _)| module))
    }

    /// Every `use` binding of `file`, in source order.
    pub fn import_bindings_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Arc<Vec<RustImportBinding>>, RustCargoRouteError> {
        if let Some(cached) = self.import_bindings.borrow().get(file).cloned() {
            return Ok(cached);
        }
        let bindings = Arc::new(match self.facts_of(file)? {
            Some(facts) => {
                let identity = self.path_identity_of(file);
                let package = &identity.package;
                facts
                    .import_targets
                    .iter()
                    .map(|target| binding_from_fact(package, &identity.crate_root_package, target))
                    .collect()
            }
            None => Vec::new(),
        });
        self.import_binding_computations
            .set(self.import_binding_computations.get() + 1);
        self.import_bindings
            .borrow_mut()
            .insert(file.clone(), Arc::clone(&bindings));
        Ok(bindings)
    }

    /// Number of files whose persisted import rows have been decoded by this
    /// query object. Repeated and cyclic reads of one file should count once.
    pub fn import_binding_computations(&self) -> u64 {
        self.import_binding_computations.get()
    }

    /// The names `file` re-exports through a non-private root `use`.
    pub fn re_exports_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Vec<RustExportFact>, RustCargoRouteError> {
        Ok(self
            .facts_of(file)?
            .map_or_else(Vec::new, |facts| facts.exports.clone()))
    }

    /// Live files that import `module_path`, spelled exactly as they write it.
    ///
    /// One indexed lookup. The result is a candidate set: an importer that
    /// writes `crate::a` and one that writes `super::a` may name the same
    /// module, and two crates may both write `alpha`. Verification is the
    /// caller's.
    pub fn files_importing_module_path(
        &self,
        module_path: &str,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        Ok(self.live_files(self.analyzer.rust_import_target_blobs(module_path)?))
    }

    pub(crate) fn files_importing_from_parent(
        &self,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        Ok(self.live_files(self.analyzer.rust_parent_import_target_blobs()?))
    }

    /// Live files whose structured imports can name `component` as a module.
    ///
    /// This covers named namespace imports and module paths ending in the
    /// component, including globs and named imports below that module. It does
    /// not include ordinary code mentions; callers still verify every returned
    /// file by resolving its forward import edges.
    pub fn files_importing_module_component(
        &self,
        component: &str,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        Ok(self.live_files(
            self.analyzer
                .rust_module_import_candidate_blobs(component)?,
        ))
    }

    /// Live files whose text mentions `identifier` in at least one of the
    /// contexts in `context_mask`.
    ///
    /// This is the `IdIndex` analogue and the entry point of a name search.
    /// Pass [`RUST_OCCURRENCE_CODE`](brokk_bifrost_core::analyzer::rust_facts::RUST_OCCURRENCE_CODE) to
    /// exclude comments and string literals,
    /// which is what a reference search wants.
    pub fn files_mentioning(
        &self,
        identifier: &str,
        context_mask: u32,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        let snapshot = self.analyzer.live_blobs();
        let mut files = Vec::new();
        for (oid, mask) in self.analyzer.rust_identifier_occurrence_blobs(identifier)? {
            if mask & context_mask == 0 {
                continue;
            }
            files.extend(snapshot.paths_for_oid(oid));
        }
        Ok(dedup_files(files))
    }

    /// Live files with an `include!` whose literal ends in `file_name`.
    ///
    /// One indexed lookup on `rust_include_edges.file_name`. The result is a
    /// candidate set under the same contract as the other inverted lookups
    /// here: two directories can both hold a `table.rs`, and only resolving
    /// each candidate's own literal against its own directory decides which
    /// one it names.
    pub fn files_with_include_named(
        &self,
        file_name: &str,
    ) -> Result<Vec<ProjectFile>, RustCargoRouteError> {
        Ok(self.live_files(self.analyzer.rust_include_blobs(file_name)?))
    }

    fn live_files(&self, oids: Vec<Oid>) -> Vec<ProjectFile> {
        let snapshot = self.analyzer.live_blobs();
        dedup_files(
            oids.into_iter()
                .flat_map(|oid| snapshot.paths_for_oid(oid))
                .collect(),
        )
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

#[allow(dead_code)]
fn binding_from_fact(
    package: &str,
    crate_root_package: &str,
    target: &RustImportTargetFact,
) -> RustImportBinding {
    let mut path = target.module_path.clone();
    if let Some(imported_name) = &target.imported_name {
        path.push(imported_name.clone());
    }
    let owner_module = compose_module(package, &target.owner_module);
    let extent = match target.local_extent {
        Some((start, end)) => RustImportExtent::LocalOnly {
            module_start: target.owner_start,
            module_end: target.owner_end,
            start,
            end,
        },
        None => RustImportExtent::Module {
            start: target.owner_start,
            end: target.owner_end,
        },
    };
    let local_name = match (&target.bound_name, target.is_glob) {
        (_, true) => RustImportBindingName::Glob,
        (Some(name), false) => RustImportBindingName::Named(name.clone().into()),
        (None, false) => {
            assert!(
                target.imported_name.is_some(),
                "non-glob Rust import without a bound or imported name"
            );
            RustImportBindingName::Unnamed
        }
    };
    RustImportBinding {
        path,
        local_name,
        is_extern_crate: target.is_extern_crate,
        is_macro_use: target.is_macro_use,
        macro_use_scope: target.macro_use_scope.clone(),
        visibility: target.visibility.clone(),
        cfg_condition: target.cfg_condition.clone(),
        importer_module: ModuleKey::with_crate_root(crate_root_package, &owner_module),
        owner_module,
        extent,
    }
}

#[allow(dead_code)]
fn dedup_files(files: Vec<ProjectFile>) -> Vec<ProjectFile> {
    let mut seen = HashSet::default();
    let mut out = Vec::with_capacity(files.len());
    for file in files {
        if seen.insert(file.clone()) {
            out.push(file);
        }
    }
    out.sort();
    out
}
