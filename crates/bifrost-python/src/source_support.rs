//! The language half of Python's resolution logic: module lookup, the export
//! index, the import binder and the skeleton renderer,
//! written as free functions over a source trait instead of as methods on
//! `PythonAnalyzer`.
//!
//! `PythonAnalyzer` (in `brokk-bifrost-analysis`) owns the lazy cells (seven
//! budgeted query caches) and implements
//! [`PythonSource`] out of its own accessors, so the functions below
//! reach back for the memoized products they need without naming the analyzer
//! type.

use crate::declarations::{
    parse_python_tree, python_project_module_components, python_repeated_root_extension_dir,
};
use crate::imports::{
    NamedFromImportDecision, PythonImportDetails, decide_named_from_import, python_import_details,
    python_namespace_binding_module, python_namespace_binding_name,
    resolve_python_module_specifier_with_roots,
};
use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::prepared_syntax::{IndexedFileFacts, PreparedSyntaxTree};
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path;
use brokk_bifrost_core::analyzer::usages::model::{
    ExportEntry, ExportIndex, ImportBinder, ImportBinding, ImportKind, ReexportStar,
};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, Language, ProjectFile};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The analyzer-resident products Python's language logic resolves through, on
/// top of the two core capability traits it reads declarations and imports
/// with. The analyzer is the only implementor and every method forwards to one
/// of its own accessors, so the cells stay where they are and no free function
/// can reach past this surface.
///
pub trait PythonSource:
    CodeUnitIndex + ImportAnalysisProvider + crate::source_facts::PythonSourceFactProvider
{
    /// Path-derived module units for `module_fq`; `None` when the store could
    /// not answer the path-symbol query at all.
    /// Cover language-local memo inputs on hits as well as misses.
    fn record_memo_inputs(&self) -> [u8; 32];

    fn path_module_fqn(&self, module_fq: &str) -> Option<Vec<CodeUnit>>;

    /// [`Self::path_module_fqn`] for a whole batch, resolved in one store
    /// transaction.
    fn path_module_fqns_batch(&self, module_fqs: &[String]) -> Vec<Option<Vec<CodeUnit>>>;

    fn definition_fqn(&self, fqn: &str) -> Vec<CodeUnit>;

    /// Every workspace Python module's project-root name, for resolving an
    /// absolute specifier written against a source root below the project root.
    ///
    /// Memoized for the analyzer generation by the implementor: the product is
    /// path math over the workspace file listing, and every import whose
    /// specifier names no indexed module asks for it.
    fn module_spellings(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonModuleSpellings>>;

    /// Supply an operation-scoped resolver for a whole-workspace scan.
    fn with_workspace_roots(
        &self,
        roots: &dyn PythonImportRoots,
        scan: &mut dyn FnMut(&dyn PythonImportRoots),
    ) {
        scan(roots);
    }

    fn module_spellings_with_roots(
        &self,
        _roots: &dyn PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<PythonModuleSpellings>> {
        self.module_spellings()
    }

    fn import_binder_with_roots(
        &self,
        file: &ProjectFile,
        _roots: &dyn PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>> {
        self.import_binder_of(file)
    }

    fn export_index_with_roots(
        &self,
        file: &ProjectFile,
        _roots: &dyn PythonImportRoots,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>> {
        self.export_index_of(file)
    }

    /// Shared by handle: both products are immutable for the analyzer
    /// generation that cached them, and callers ask for them once per receiver
    /// type, annotation or export name, so deep-cloning the whole map out of
    /// the cache on every hit was pure waste.
    fn import_binder_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ImportBinder>>;

    fn export_index_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<ExportIndex>>;

    /// The admitted active syntax for executable-body and use-site queries.
    /// Captured declaration properties are read from signature metadata.
    /// `None` is unavailable and does not authorize a declaration parser
    /// fallback. The token proves the request cache is live.
    fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<PreparedSyntaxTree>>;

    /// Every file's indexed facts, visited in the analyzer's own bulk-read
    /// batches. `None` marks a file the index carries no record for.
    fn visit_file_facts(
        &self,
        files: &[ProjectFile],
        keep_going: &dyn Fn() -> bool,
        visit: &mut dyn FnMut(&ProjectFile, Option<&dyn IndexedFileFacts>),
    );
}

/// Import roots for one operation. Implementations may memoize and replay reads.
pub trait PythonImportRoots: Sync {
    /// An existing operation memo, if this resolver owns one.
    fn operation_roots(&self) -> Option<&dyn PythonImportRoots> {
        None
    }
    /// A selected anchor, including a successfully selected absence.
    fn prefetched_module_name(&self, _file: &ProjectFile) -> Option<Option<String>> {
        None
    }
    /// A complete operation-local path answer, when this question was prefetched.
    fn prefetched_path_module_fqn(&self, _module_fq: &str) -> Option<Vec<CodeUnit>> {
        None
    }
    /// Batch lookups retain the batch path's authority semantics.
    fn prefetched_batch_path_module_fqn(&self, module_fq: &str) -> Option<Vec<CodeUnit>> {
        self.prefetched_path_module_fqn(module_fq)
    }
    fn selection(
        &self,
        project: &dyn Project,
        file: &ProjectFile,
    ) -> crate::declarations::PythonImportRootOutcome {
        crate::declarations::python_import_root_selection(project, file)
    }
}

pub struct UncachedImportRoots;
impl PythonImportRoots for UncachedImportRoots {}

/// Keep only the candidates an absolute import written in `importer` can mean.
///
/// A Python module name is path-derived and relative to an import root, so one
/// snapshot that vendors two distributions side by side spells the same module
/// twice: Feathr's `registry/purview-registry/registry/models.py` and
/// `registry/sql-registry/registry/models.py` are both `registry.models`
/// (#3475). Python resolves an absolute import against the `sys.path` entries
/// the importing program runs with, and the entry always on it is the root the
/// importing file itself lives under, so that root's module is the one the
/// import means. An enclosing root qualifies as well as the importer's own
/// package root, which is what lets a distribution's top-level script import
/// its own packages; when more than one qualifies, the nearest one shadows the
/// rest the way a closer `sys.path` entry does.
///
/// A candidate set that no containing root owns survives whole. That leaves a
/// genuine cross-root import resolvable and keeps the ambiguity visible to
/// whichever caller asked for a unique identity, rather than inventing a
/// preference the workspace does not state.
pub fn retain_modules_for_importer<T>(
    project: &dyn Project,
    importer: &ProjectFile,
    candidates: &mut Vec<T>,
    source_of: impl Fn(&T) -> &ProjectFile,
) {
    retain_modules_for_importer_with_roots(
        project,
        importer,
        candidates,
        source_of,
        &UncachedImportRoots,
    )
}

pub(crate) fn retain_modules_for_importer_with_roots<T>(
    project: &dyn Project,
    importer: &ProjectFile,
    candidates: &mut Vec<T>,
    source_of: impl Fn(&T) -> &ProjectFile,
    roots: &dyn PythonImportRoots,
) {
    let mut selected = HashMap::default();
    for candidate in candidates.iter() {
        let source = source_of(candidate);
        debug_assert_eq!(
            importer.root(),
            source.root(),
            "one workspace's Python files share one project root"
        );
        match roots.selection(project, source) {
            crate::declarations::PythonImportRootOutcome::Selected(root) => {
                selected.insert(source.clone(), root.canonical);
            }
            crate::declarations::PythonImportRootOutcome::Unknown(_) => return,
        }
    }
    retain_nearest_owning_root(importer.rel_path(), candidates, |candidate| {
        selected[source_of(candidate)].clone()
    });
}

/// The `sys.path`-entry shadowing rule on its own: keep the candidates whose
/// root contains `importer`, nearest first, and leave a set no candidate root
/// owns untouched.
///
/// Shared by native environment routes and the legacy candidate lookups.
/// A candidate found by its
/// identity has the root [`crate::declarations::python_import_root_selection`] named for it; a candidate found
/// by [`PythonModuleSpellings`] has the root the specifier was written against.
/// Both are resolved against the importing program's path the same way.
pub fn retain_nearest_owning_root<T>(
    importer: &Path,
    candidates: &mut Vec<T>,
    root_of: impl Fn(&T) -> PathBuf,
) {
    if candidates.len() < 2 {
        return;
    }
    let owning_depth = |candidate: &T| {
        let root = root_of(candidate);
        importer
            .starts_with(&root)
            .then(|| root.components().count())
    };
    let depths = candidates.iter().map(owning_depth).collect::<Vec<_>>();
    let Some(nearest) = depths.iter().copied().flatten().max() else {
        return;
    };
    *candidates = std::mem::take(candidates)
        .into_iter()
        .zip(depths)
        .filter(|(_, depth)| *depth == Some(nearest))
        .map(|(candidate, _)| candidate)
        .collect();
}

/// One workspace Python module, named from the project root.
#[derive(Clone, Debug)]
struct ProjectRootModuleName {
    file: ProjectFile,
    components: Vec<String>,
}

/// A module whose project-root name *ends with* an absolute specifier, and the
/// source root that spelling would have to be written against.
///
/// This is candidate evidence, not binding evidence: a tail match only says the
/// file could be the module if its implied root were on the importing program's
/// path. [`PythonModuleSpellings::establishes_source_root`] decides whether the
/// workspace's own structure makes that root real, and only an established
/// candidate ever binds.
#[derive(Clone, Debug)]
pub struct PythonSourceRootModule {
    pub file: ProjectFile,
    /// The directory the specifier is resolved against: `file`'s relative path
    /// with the specifier's own components removed. Never empty, because the
    /// project root is the spelling the module index already answers exactly.
    pub source_root: PathBuf,
}

/// Every workspace Python module's project-root name, keyed by its last
/// component.
///
/// A Python module name is path-derived and relative to a `sys.path` entry, so
/// one file has one valid absolute name per ancestor directory on that path:
/// `dependency/core/lib/common/__init__.py` is `dependency.core.lib.common`
/// from the project root and `core.lib.common` from `dependency/`, which is the
/// entry dayu's `PYTHONPATH` adds and the only one its sources ever write
/// (#3506). Exactly one of those names is the module's identity, so an import
/// written against any other root has to be matched against the *end* of the
/// project-root name. The last component is the one part every name of a module
/// shares, so it is the key.
///
/// Built from path math over the workspace file listing: no parse, no store
/// read, and no `sys.path` guess -- a candidate only ever comes back paired
/// with the root that would have to be on the path for it to be the answer.
/// The same listing states which directories are packages, which is the
/// evidence a root without a packaging declaration is established by. A root
/// below a packaging declaration is established by the one thing the listing
/// cannot state -- the package marker's own `__path__` extension -- so those
/// markers, and only the markers that could state one, are read.
#[derive(Default)]
pub struct PythonModuleSpellings {
    project: Option<Arc<dyn Project>>,
    listing_unavailable: bool,
    by_last_component: HashMap<String, Vec<ProjectRootModuleName>>,
    initializers: Vec<ProjectFile>,
    /// Every directory of the snapshot that holds an `__init__.py`, i.e. every
    /// package directory the workspace states.
    package_dirs: HashSet<PathBuf>,
    /// The directories a package marker adds to its own `__path__`, by the
    /// package directory that states them, once the statements a later
    /// `__path__` assignment replaces are dropped.
    ///
    /// `rtdetr_pose/__init__.py` appending `rtdetr_pose/rtdetr_pose` is what
    /// makes the shorter spelling `rtdetr_pose.config` name the file the
    /// declared root already names `rtdetr_pose.rtdetr_pose.config`, and it is
    /// the only thing that does: the repeated directory name, and the empty
    /// markers that make the directories packages, state nothing -- nor does
    /// an append in a branch that never runs, one whose guard another branch
    /// holds, or one a later `__path__ = ...` discards (#3506).
    path_extensions: HashMap<PathBuf, HashSet<PathBuf>>,
}

impl std::fmt::Debug for PythonModuleSpellings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PythonModuleSpellings")
            .field("by_last_component", &self.by_last_component)
            .field("package_dirs", &self.package_dirs)
            .field("path_extensions", &self.path_extensions)
            .finish_non_exhaustive()
    }
}

impl PythonModuleSpellings {
    pub fn unavailable(project: Arc<dyn Project>) -> Self {
        Self {
            project: Some(project),
            listing_unavailable: true,
            ..Self::default()
        }
    }

    pub fn listing_unavailable(&self) -> bool {
        self.listing_unavailable
    }

    pub fn estimated_retained_bytes(&self) -> usize {
        let modules = self
            .by_last_component
            .iter()
            .map(|(name, entries)| {
                name.capacity()
                    + entries.capacity() * std::mem::size_of::<ProjectRootModuleName>()
                    + entries
                        .iter()
                        .map(|entry| {
                            brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                                &entry.file,
                            ) + entry.components.capacity() * std::mem::size_of::<String>()
                                + entry.components.iter().map(String::capacity).sum::<usize>()
                        })
                        .sum::<usize>()
            })
            .sum::<usize>();
        let packages = self
            .package_dirs
            .iter()
            .map(|path| path.as_os_str().len())
            .sum::<usize>();
        let extensions = self
            .path_extensions
            .iter()
            .map(|(path, targets)| {
                path.as_os_str().len()
                    + targets
                        .iter()
                        .map(|target| target.as_os_str().len())
                        .sum::<usize>()
            })
            .sum::<usize>();
        modules
            + self.initializers.capacity() * std::mem::size_of::<ProjectFile>()
            + self
                .initializers
                .iter()
                .map(|file| {
                    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(file)
                })
                .sum::<usize>()
            + packages
            + extensions
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(
                String,
                Vec<ProjectRootModuleName>,
            )>(self.by_last_component.capacity())
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<PathBuf>(
                self.package_dirs.capacity(),
            )
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(PathBuf, HashSet<PathBuf>)>(
                self.path_extensions.capacity(),
            )
            + self
                .path_extensions
                .values()
                .map(|targets| {
                    brokk_bifrost_core::hash::allocated_table_slot_bytes::<PathBuf>(
                        targets.capacity(),
                    )
                })
                .sum::<usize>()
    }

    /// Complete spelling authority, including selected packaging roots and executed path extensions.
    /// Sorting rows removes hash iteration order; source text never enters this projection.
    pub fn authority_rows(&self) -> Vec<String> {
        self.authority_rows_with_selection(|file| {
            self.project()
                .map(|project| crate::declarations::python_import_root_selection(project, file))
        })
    }

    pub fn authority_rows_with(
        &self,
        declared_root: impl Fn(&ProjectFile) -> Option<PathBuf>,
    ) -> Vec<String> {
        self.authority_rows_with_root_label(|file| {
            format!(
                "{:?}",
                declared_root(file).map(|path| {
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path)
                })
            )
        })
    }

    pub fn authority_rows_with_selection(
        &self,
        selection: impl Fn(&ProjectFile) -> Option<crate::declarations::PythonImportRootOutcome>,
    ) -> Vec<String> {
        self.authority_rows_with_root_label(|file| match selection(file) {
            Some(crate::declarations::PythonImportRootOutcome::Selected(root)) => format!(
                "{:?}",
                root.declared.map(|path| {
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(&path)
                })
            ),
            Some(crate::declarations::PythonImportRootOutcome::Unknown(unknown)) => format!(
                "Unknown({:?}, {:?})",
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(&unknown.manifest),
                unknown.cause
            ),
            None => "None".to_owned(),
        })
    }

    fn authority_rows_with_root_label(
        &self,
        root_label: impl Fn(&ProjectFile) -> String,
    ) -> Vec<String> {
        let mut rows = Vec::new();
        if self.listing_unavailable {
            rows.push("listing:unavailable".to_owned());
        }
        for (last, candidates) in &self.by_last_component {
            for candidate in candidates {
                let root = root_label(&candidate.file);
                rows.push(format!(
                    "module:{last:?}:{:?}:{:?}:{root}",
                    brokk_bifrost_core::path_utils::rel_path_string(&candidate.file),
                    candidate.components
                ));
            }
        }
        rows.extend(self.package_dirs.iter().map(|directory| {
            format!(
                "package:{:?}",
                brokk_bifrost_core::path_utils::workspace_relative_slash_path(directory)
            )
        }));
        for (directory, extensions) in &self.path_extensions {
            for extension in extensions {
                rows.push(format!(
                    "extension:{:?}:{:?}",
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(directory),
                    brokk_bifrost_core::path_utils::workspace_relative_slash_path(extension)
                ));
            }
        }
        rows.sort();
        rows
    }

    pub(crate) fn project(&self) -> Option<&dyn Project> {
        self.project.as_deref()
    }

    /// Index the snapshot's Python files.
    ///
    /// `project` supplies the same snapshot as the listing, including unsaved
    /// marker text and packaging declarations. Marker source is read only when
    /// it can state a path extension. The retained handle owns no new index.
    pub fn build(files: impl IntoIterator<Item = ProjectFile>, project: Arc<dyn Project>) -> Self {
        let mut by_last_component: HashMap<String, Vec<ProjectRootModuleName>> = HashMap::default();
        let mut package_dirs: HashSet<PathBuf> = HashSet::default();
        let mut package_markers: Vec<ProjectFile> = Vec::new();
        let mut initializers = Vec::new();
        for file in files {
            if file.rel_path().file_stem().and_then(|name| name.to_str()) == Some("__init__") {
                initializers.push(file.clone());
            }
            if file.rel_path().file_name().and_then(|name| name.to_str()) == Some("__init__.py")
                && let Some(directory) = file.rel_path().parent()
            {
                package_dirs.insert(directory.to_path_buf());
                package_markers.push(file.clone());
            }
            let components = python_project_module_components(&file);
            let Some(last) = components.last() else {
                continue;
            };
            by_last_component
                .entry(last.clone())
                .or_default()
                .push(ProjectRootModuleName { file, components });
        }
        let mut path_extensions: HashMap<PathBuf, HashSet<PathBuf>> = HashMap::default();
        for marker in package_markers {
            let Some(directory) = marker.rel_path().parent() else {
                continue;
            };
            if !python_package_holds_a_repeat_of_itself(directory, &package_dirs) {
                continue;
            }
            let Ok(source) = project.read_source(&marker) else {
                continue;
            };
            let extended = parse_python_tree(&source)
                .map(|tree| {
                    crate::package_paths::appended_path_dirs(tree.root_node(), &source)
                        .into_iter()
                        .filter_map(|relative| {
                            brokk_bifrost_core::path_utils::normalize_relative_path_from(
                                directory, &relative,
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if !extended.is_empty() {
                path_extensions
                    .entry(directory.to_path_buf())
                    .or_default()
                    .extend(extended);
            }
        }
        Self {
            project: Some(project),
            listing_unavailable: false,
            by_last_component,
            initializers,
            package_dirs,
            path_extensions,
        }
    }

    /// Physical Python files whose project-root name equals or ends with this name,
    /// paired with the source root that would give it that name. Unlike
    /// `suffix_candidates`, this includes equal-length and single-component names.
    pub(crate) fn exact_contenders(&self, module_fq: &str) -> Vec<PythonSourceRootModule> {
        if module_fq.starts_with('.') {
            return Vec::new();
        }
        let components = parse_symbol_path(Language::Python, module_fq);
        let Some(last) = components.last() else {
            return Vec::new();
        };
        let mut modules = Vec::new();
        for candidate in self
            .by_last_component
            .get(last.as_str())
            .into_iter()
            .flatten()
        {
            let Some(dropped) = candidate.components.len().checked_sub(components.len()) else {
                continue;
            };
            if candidate.components[dropped..] != components[..] {
                continue;
            }
            modules.push(PythonSourceRootModule {
                file: candidate.file.clone(),
                source_root: candidate
                    .file
                    .rel_path()
                    .components()
                    .take(dropped)
                    .collect(),
            });
        }
        if components.as_slice() == ["__init__"] {
            for file in &self.initializers {
                let root = file.rel_path().parent().unwrap_or_else(|| Path::new(""));
                if !root.as_os_str().is_empty() {
                    modules.push(PythonSourceRootModule {
                        file: file.clone(),
                        source_root: root.to_path_buf(),
                    });
                }
            }
        }
        modules
    }

    /// The modules whose project-root name ends with `module_fq`, each with the
    /// source root that would make the shorter name the right one.
    ///
    /// The project-root name itself is deliberately absent: that one is the
    /// module's identity, which the module index answers exactly, so this
    /// reports only the additional names and only for a dotted specifier. A
    /// single-component specifier names a top-level module, every top-level
    /// workspace module is already named from the project root, and a bare name
    /// that merely matches the last component of a deeper module is a
    /// coincidence rather than a source root -- the stdlib `typing` must not
    /// resolve to a workspace's own `seaborn._core.typing`.
    pub fn suffix_candidates(&self, module_fq: &str) -> Vec<PythonSourceRootModule> {
        // A leading dot makes the specifier relative to the importing file's own
        // package, which `resolve_python_module_specifier` resolves before any
        // lookup; no `sys.path` entry takes part in it.
        if module_fq.starts_with('.') {
            return Vec::new();
        }
        let components = parse_symbol_path(Language::Python, module_fq);
        let Some(last) = components.last().filter(|_| components.len() > 1) else {
            return Vec::new();
        };
        let mut modules = Vec::new();
        for candidate in self
            .by_last_component
            .get(last.as_str())
            .into_iter()
            .flatten()
        {
            // A proper suffix only, so a shorter or equal-length name cannot
            // match: an equal one is the identity this does not answer.
            let Some(dropped) = candidate
                .components
                .len()
                .checked_sub(components.len())
                .filter(|dropped| *dropped > 0)
            else {
                continue;
            };
            if candidate.components[dropped..] != components[..] {
                continue;
            }
            // The dropped components are the leading directories of the file's
            // own relative path, so they are the source root exactly.
            let source_root: PathBuf = candidate
                .file
                .rel_path()
                .components()
                .take(dropped)
                .collect();
            debug_assert!(
                !source_root.as_os_str().is_empty(),
                "dropping a component of {:?} leaves a directory",
                candidate.file.rel_path()
            );
            modules.push(PythonSourceRootModule {
                file: candidate.file.clone(),
                source_root,
            });
        }
        modules
    }

    /// Whether the workspace's own structure establishes `candidate`'s implied
    /// source root as a root the candidate's specifier can be written against.
    ///
    /// Two kinds of evidence count, and a candidate with neither stays only a
    /// candidate.
    ///
    /// A packaging manifest that declares a root for the candidate's file
    /// (`tool.setuptools.packages.find.where`, `setup.py`'s `package_dir`) is
    /// the workspace stating the root itself, and it is authoritative for the
    /// files below it: the specifier is then the file's declared module name
    /// and nowhere else. `source/realpkg/vendor/api.py` under
    /// `where = ["source"]` is `realpkg.vendor.api`, so `vendor.api` -- whose
    /// implied root is `source/realpkg` -- does not name it, even though a
    /// package chain runs from that implied root down to it. A declaration of
    /// the project root counts the same way: `where = ["."]` is the workspace
    /// saying its packages begin at the project root, which is not the same as
    /// saying nothing, so `otherpkg/vendor/api.py` is `otherpkg.vendor.api` and
    /// `vendor.api` -- whose implied root is `otherpkg`, a package the
    /// declaration names -- does not name it either (#3506).
    ///
    /// A declaration leaves one shorter spelling open, the double-nested
    /// distribution directory, because there the specifier writes the implied
    /// root's own name again before the module's path:
    /// `rtdetr_pose/rtdetr_pose/config.py` is `rtdetr_pose.config` from
    /// `rtdetr_pose/`. The shape is not the evidence, because it is only a
    /// repeated directory name: the package the specifier starts from has to
    /// state that the repeated directory is on its search path, by adding it to
    /// its own `__path__` in its `__init__.py`
    /// ([`python_repeated_root_extension_dir`] names the directory that
    /// statement has to name), and the statement has to be one the interpreter
    /// runs and keeps: an append behind `if False:` and an append a later
    /// `__path__ = ...` replaces are not that statement. With that statement,
    /// and only with it, the declared root keeps admitting the spelling; the
    /// module still has to be reached through a real package chain from the
    /// implied root.
    ///
    /// Without a declaration the evidence has to be the snapshot's own package
    /// chain: every directory from the implied root down to the candidate's own
    /// directory must hold an `__init__.py`, so the specifier names a complete
    /// package/module chain that starts at that root. This is what
    /// `dependency/core/lib/common/__init__.py` has for `core.lib.common` when
    /// `dependency/` is on `PYTHONPATH`, and what
    /// `rtdetr_pose/rtdetr_pose/config.py` has for `rtdetr_pose.config` in a
    /// project that declares no packages at all. A bare tail match with no
    /// chain behind it is not proof of a root and never binds (#3506).
    pub fn establishes_source_root(&self, candidate: &PythonSourceRootModule) -> bool {
        self.establishes_source_root_with(candidate, &UncachedImportRoots)
    }

    fn establishes_source_root_with(
        &self,
        candidate: &PythonSourceRootModule,
        roots: &dyn PythonImportRoots,
    ) -> bool {
        let selected = match roots.selection(
            self.project()
                .expect("source-root candidates have a selected project"),
            &candidate.file,
        ) {
            crate::declarations::PythonImportRootOutcome::Selected(selected) => selected,
            crate::declarations::PythonImportRootOutcome::Unknown(_) => return false,
        };
        if let Some(declared) = selected.declared {
            if declared == candidate.source_root {
                return true;
            }
            let Some(extension) = python_repeated_root_extension_dir(
                &candidate.file,
                &candidate.source_root,
                &declared,
            ) else {
                return false;
            };
            return self.package_chain_reaches_module(candidate)
                && self
                    .path_extensions
                    .get(&candidate.source_root)
                    .is_some_and(|extended| extended.contains(&extension));
        }
        self.package_chain_reaches_module(candidate)
    }

    /// Whether a complete `__init__.py` package chain runs from the candidate's
    /// implied source root down to its own module.
    ///
    /// This is the snapshot's own evidence that the implied root is a root the
    /// specifier can be written against: every directory from it down to the
    /// file's directory is a package the workspace states, so the written name
    /// runs through that package chain rather than through a coincidence of the
    /// file's last path component.
    fn package_chain_reaches_module(&self, candidate: &PythonSourceRootModule) -> bool {
        debug_assert!(
            candidate
                .file
                .rel_path()
                .starts_with(&candidate.source_root),
            "a candidate's implied root is a prefix of its own path"
        );
        let mut directory = candidate.file.rel_path().parent();
        while let Some(current) = directory {
            if !self.package_dirs.contains(current) {
                return false;
            }
            if current == candidate.source_root {
                return true;
            }
            directory = current.parent();
        }
        false
    }
}

/// Whether `directory` is a package that holds a directory of its own name
/// which is also a package.
///
/// This is the only layout a package marker has a repeated spelling to extend
/// `__path__` for, and it is a name-only question the listing answers, so the
/// markers whose source could state a path extension are the only ones ever
/// read (#3506).
fn python_package_holds_a_repeat_of_itself(
    directory: &Path,
    package_dirs: &HashSet<PathBuf>,
) -> bool {
    directory
        .file_name()
        .is_some_and(|name| package_dirs.contains(&directory.join(name)))
}

/// The module `module_fq` names, as written in `importer`.
///
/// `importer` is `None` for an FQN-level question that no import statement
/// asked -- a dotted name looked up on its own has no import root to be
/// resolved against. With an importer the candidates are narrowed by
/// [`retain_modules_for_importer`] first, and a specifier the index holds under
/// no name at all falls through to [`module_under_source_root`].
pub fn resolve_module_code_unit(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fq: &str,
) -> Option<CodeUnit> {
    resolve_module_code_unit_with_roots(python, importer, module_fq, &UncachedImportRoots)
}

pub fn resolve_module_code_unit_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fq: &str,
    roots: &dyn PythonImportRoots,
) -> Option<CodeUnit> {
    match resolve_module_code_unit_outcome_with_roots(python, importer, module_fq, roots) {
        ModuleLookupOutcome::Resolved(unit) => Some(unit),
        _ => None,
    }
}

#[derive(Clone)]
pub(crate) enum ModuleLookupOutcome {
    Resolved(CodeUnit),
    Ambiguous,
    Withheld,
    Missing,
}

/// Check path contenders before accepting an indexed answer. Unknown mounts have
/// no path-symbol row, but their physical paths still compete for the spelling.
/// Returns `Err(())` when resolution must be withheld, or `Ok(modules)` with the
/// nearest-owning-root module candidates (0, 1, or N for ambiguous multi-root
/// spellings).
fn resolve_indexed_modules_for_importer(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fq: &str,
    units: Vec<CodeUnit>,
    roots: &dyn PythonImportRoots,
    spellings: &PythonModuleSpellings,
    keep_going: &mut dyn FnMut() -> bool,
) -> Result<Vec<CodeUnit>, ()> {
    use crate::declarations::PythonImportRootOutcome;
    if module_fq.starts_with('.') {
        return Err(());
    }
    let mut modules = units
        .into_iter()
        .filter(CodeUnit::is_module)
        .collect::<Vec<_>>();
    let mut selected = HashMap::default();
    for unit in &modules {
        if !keep_going() {
            return Err(());
        }
        match roots.selection(python.project(), unit.source()) {
            PythonImportRootOutcome::Selected(root) => {
                selected.insert(unit.source().clone(), root.canonical);
            }
            PythonImportRootOutcome::Unknown(_) => return Err(()),
        }
    }
    let nearest = importer.and_then(|importer| {
        selected
            .values()
            .filter(|root| importer.rel_path().starts_with(root))
            .map(|root| root.components().count())
            .max()
    });
    if spellings.listing_unavailable() {
        return Err(());
    }
    for prefix in module_fq
        .match_indices('.')
        .map(|(index, _)| &module_fq[..index])
        .chain(std::iter::once(module_fq))
        .filter(|prefix| !prefix.is_empty())
    {
        let mut prefix_nearest = (prefix == module_fq).then_some(nearest).flatten();
        if let Some(importer) = importer {
            let mut max_unknown_depth: Option<usize> = None;
            let mut non_owning = Vec::new();
            for contender in spellings.exact_contenders(prefix) {
                if !keep_going() {
                    return Err(());
                }
                if importer.rel_path().starts_with(&contender.source_root) {
                    match roots.selection(python.project(), &contender.file) {
                        PythonImportRootOutcome::Selected(root)
                            if root.canonical == contender.source_root =>
                        {
                            let depth = root.canonical.components().count();
                            prefix_nearest =
                                Some(prefix_nearest.map_or(depth, |prev| prev.max(depth)));
                        }
                        PythonImportRootOutcome::Unknown(_) => {
                            let depth = contender.source_root.components().count();
                            max_unknown_depth =
                                Some(max_unknown_depth.map_or(depth, |prev| prev.max(depth)));
                        }
                        _ => {}
                    }
                } else {
                    non_owning.push(contender);
                }
            }
            if let Some(unknown_depth) = max_unknown_depth
                && prefix_nearest.is_none_or(|depth| unknown_depth >= depth)
            {
                return Err(());
            }
            if prefix_nearest.is_none() {
                for contender in non_owning {
                    if !keep_going() {
                        return Err(());
                    }
                    if matches!(
                        roots.selection(python.project(), &contender.file),
                        PythonImportRootOutcome::Unknown(_)
                    ) {
                        return Err(());
                    }
                }
            }
        } else {
            for contender in spellings.exact_contenders(prefix) {
                if !keep_going() {
                    return Err(());
                }
                if matches!(
                    roots.selection(python.project(), &contender.file),
                    PythonImportRootOutcome::Unknown(_)
                ) {
                    return Err(());
                }
            }
        }
    }
    if let Some(importer) = importer {
        retain_nearest_owning_root(importer.rel_path(), &mut modules, |unit| {
            selected[unit.source()].clone()
        });
    }
    Ok(modules)
}

fn indexed_module_for_importer(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fq: &str,
    units: Vec<CodeUnit>,
    roots: &dyn PythonImportRoots,
    spellings: &PythonModuleSpellings,
    keep_going: &mut dyn FnMut() -> bool,
) -> ModuleLookupOutcome {
    match resolve_indexed_modules_for_importer(
        python, importer, module_fq, units, roots, spellings, keep_going,
    ) {
        Err(()) => ModuleLookupOutcome::Withheld,
        Ok(mut modules) => match modules.len() {
            0 => ModuleLookupOutcome::Missing,
            1 => ModuleLookupOutcome::Resolved(modules.remove(0)),
            _ => ModuleLookupOutcome::Ambiguous,
        },
    }
}

/// Unknown mounts also prevent a negative proof for an external module.
pub fn module_lookup_may_be_withheld(
    python: &dyn PythonSource,
    module_fq: &str,
    mut keep_going: impl FnMut() -> bool,
) -> bool {
    let spellings = python.module_spellings();
    matches!(
        indexed_module_for_importer(
            python,
            None,
            module_fq,
            Vec::new(),
            &UncachedImportRoots,
            &spellings,
            &mut keep_going,
        ),
        ModuleLookupOutcome::Withheld
    )
}

/// Apply the same contender decision to an already bounded module lookup.
pub fn retain_named_modules_for_importer(
    python: &dyn PythonSource,
    importer: &ProjectFile,
    module_fq: &str,
    modules: Vec<CodeUnit>,
    mut keep_going: impl FnMut() -> bool,
) -> Option<CodeUnit> {
    let spellings = python.module_spellings();
    match indexed_module_for_importer(
        python,
        Some(importer),
        module_fq,
        modules,
        &UncachedImportRoots,
        &spellings,
        &mut keep_going,
    ) {
        ModuleLookupOutcome::Resolved(unit) => Some(unit),
        _ => None,
    }
}

pub(crate) fn resolve_module_code_unit_outcome_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fq: &str,
    roots: &dyn PythonImportRoots,
) -> ModuleLookupOutcome {
    if module_fq.starts_with('.') {
        return ModuleLookupOutcome::Withheld;
    }
    let units = roots
        .prefetched_path_module_fqn(module_fq)
        .or_else(|| python.path_module_fqn(module_fq))
        .unwrap_or_else(|| python.definition_fqn(module_fq));
    let spellings = python.module_spellings_with_roots(roots);
    let indexed = indexed_module_for_importer(
        python,
        importer,
        module_fq,
        units,
        roots,
        &spellings,
        &mut || true,
    );
    match indexed {
        ModuleLookupOutcome::Missing => {
            let Some(importer) = importer else {
                return ModuleLookupOutcome::Missing;
            };
            match module_under_source_root(&spellings, importer, module_fq, roots) {
                Some(unit) => ModuleLookupOutcome::Resolved(unit),
                None => ModuleLookupOutcome::Missing,
            }
        }
        other => other,
    }
}

/// The file an absolute `module_fq` names when it is written against a source
/// root the workspace's own structure establishes.
///
/// Python resolves an absolute import against the `sys.path` entries the
/// importing program runs with. A workspace states the project root and its
/// packaging roots, and [`crate::declarations::python_import_root_selection`] names modules from those; it does
/// not state an entry only `PYTHONPATH` adds -- dayu's `dependency/`, whose
/// `core.lib.common` is indexed as `dependency.core.lib.common` -- and a
/// distribution directory holding a same-named package makes the inner package
/// importable under both spellings, so YOLOZU's `rtdetr_pose/rtdetr_pose` is
/// indexed as `rtdetr_pose.rtdetr_pose.config` and written as
/// `rtdetr_pose.config` (#3506).
///
/// A tail match alone is not that evidence: `source/realpkg/vendor/api.py`
/// ends in `vendor/api.py`, but under `where = ["source"]` it is
/// `realpkg.vendor.api` and nothing else. What establishes a root is the
/// snapshot's own structure -- a packaging manifest that declares it, or a
/// complete `__init__.py` package chain from it down to the module -- and only
/// a candidate whose implied root is established that way binds.
/// [`PythonModuleSpellings::establishes_source_root`] is that decision; the
/// candidates it rejects stay visible to the diagnostics as the spellings the
/// workspace does index, which is a resolution gap and not externality.
///
/// Uniqueness is required after the same nearest-root narrowing an indexed
/// module gets: two workspace copies of one module are an ambiguity the
/// workspace does not resolve, and choosing between them here would invent a
/// preference it never stated (#3475's rule, applied to the roots it cannot
/// see).
pub(crate) fn python_module_file_under_source_root_with_roots(
    spellings: &PythonModuleSpellings,
    importer: &ProjectFile,
    module_fq: &str,
    roots: &dyn PythonImportRoots,
) -> Option<ProjectFile> {
    let mut candidates = spellings.suffix_candidates(module_fq);
    let project = spellings.project()?;
    retain_nearest_owning_root(importer.rel_path(), &mut candidates, |candidate| {
        candidate.source_root.clone()
    });
    if candidates.iter().any(|candidate| {
        matches!(
            roots.selection(project, &candidate.file),
            crate::declarations::PythonImportRootOutcome::Unknown(_)
        )
    }) {
        return None;
    }
    candidates.retain(|candidate| spellings.establishes_source_root_with(candidate, roots));
    let [candidate] = candidates.as_slice() else {
        return None;
    };
    debug_assert_eq!(
        importer.root(),
        candidate.file.root(),
        "one workspace's Python files share one project root"
    );
    Some(candidate.file.clone())
}

/// [`python_module_file_under_source_root_with_roots`] as the module unit the store-backed
/// resolvers answer with. The unit is built from the file's own path, which is
/// where its identity comes from, so it is the same unit the path-symbol index
/// holds for that file.
fn module_under_source_root(
    spellings: &PythonModuleSpellings,
    importer: &ProjectFile,
    module_fq: &str,
    roots: &dyn PythonImportRoots,
) -> Option<CodeUnit> {
    let file =
        python_module_file_under_source_root_with_roots(spellings, importer, module_fq, roots)?;
    let crate::declarations::PythonImportRootOutcome::Selected(root) =
        roots.selection(spellings.project()?, &file)
    else {
        return None;
    };
    let components =
        crate::declarations::python_module_components_from_root(&file, &root.canonical);
    crate::declarations::module_code_unit_from_components(&file, &components)
}

/// Batched sibling of `resolve_module_code_unit`: resolves every FQN's path-symbol lookup in one
/// store transaction instead of one per FQN, then falls back to the (unbatched, rarer)
/// definition-lookup path per FQN exactly as the single-FQN version does. Preserves its per-item
/// semantics precisely, including that a path lookup which succeeds but finds no module unit does
/// *not* fall through to the definition lookup.
pub fn resolve_module_code_units_batch_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fqs: &[String],
    roots: &dyn PythonImportRoots,
) -> Vec<Option<CodeUnit>> {
    resolve_module_code_unit_outcomes_batch_with_roots(python, importer, module_fqs, roots)
        .into_iter()
        .map(|outcome| match outcome {
            ModuleLookupOutcome::Resolved(unit) => Some(unit),
            _ => None,
        })
        .collect()
}

fn resolve_module_candidates_batch_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fqs: &[String],
    roots: &dyn PythonImportRoots,
) -> Vec<Result<Vec<CodeUnit>, ()>> {
    if !module_fqs.is_empty() && module_fqs.iter().all(|name| name.starts_with('.')) {
        return vec![Err(()); module_fqs.len()];
    }
    let mut missing = Vec::new();
    let mut path_results: Vec<_> = module_fqs
        .iter()
        .enumerate()
        .map(|(i, name)| {
            match if name.starts_with('.') {
                Some(Vec::new())
            } else {
                roots.prefetched_batch_path_module_fqn(name)
            } {
                Some(units) => Some(Some(units)),
                None => {
                    missing.push((i, name.clone()));
                    None
                }
            }
        })
        .collect();
    let names: Vec<_> = missing.iter().map(|(_, name)| name.clone()).collect();
    if !names.is_empty() || module_fqs.is_empty() {
        for ((i, _), result) in missing
            .into_iter()
            .zip(python.path_module_fqns_batch(&names))
        {
            path_results[i] = Some(result);
        }
    }
    let spellings = python.module_spellings_with_roots(roots);
    module_fqs
        .iter()
        .zip(path_results)
        .map(|(name, result)| {
            if name.starts_with('.') {
                return Err(());
            }
            let units = result
                .expect("all path questions resolved")
                .unwrap_or_else(|| python.definition_fqn(name));
            let mut modules = resolve_indexed_modules_for_importer(
                python,
                importer,
                name,
                units,
                roots,
                &spellings,
                &mut || true,
            )?;
            if modules.is_empty()
                && let Some(importer) = importer
                && let Some(unit) = module_under_source_root(&spellings, importer, name, roots)
            {
                modules.push(unit);
            }
            Ok(modules)
        })
        .collect()
}

pub(crate) fn resolve_module_code_unit_outcomes_batch_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fqs: &[String],
    roots: &dyn PythonImportRoots,
) -> Vec<ModuleLookupOutcome> {
    resolve_module_candidates_batch_with_roots(python, importer, module_fqs, roots)
        .into_iter()
        .map(|result| match result {
            Err(()) => ModuleLookupOutcome::Withheld,
            Ok(mut modules) => match modules.len() {
                0 => ModuleLookupOutcome::Missing,
                1 => ModuleLookupOutcome::Resolved(modules.remove(0)),
                _ => ModuleLookupOutcome::Ambiguous,
            },
        })
        .collect()
}

/// Resolve a batch of module spellings to all surviving candidate files plus
/// whether any spelling was withheld by an unknown packaging root.
pub(crate) fn resolve_module_file_outcomes_batch_with_roots(
    python: &dyn PythonSource,
    importer: Option<&ProjectFile>,
    module_fqs: &[String],
    roots: &dyn PythonImportRoots,
) -> (HashSet<ProjectFile>, bool) {
    let mut files = HashSet::default();
    let mut withheld = false;
    for result in resolve_module_candidates_batch_with_roots(python, importer, module_fqs, roots) {
        match result {
            Err(()) => withheld = true,
            Ok(modules) => {
                for unit in modules {
                    files.insert(unit.source().clone());
                }
            }
        }
    }
    (files, withheld)
}

pub fn compute_export_index_of(
    python: &dyn PythonSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> ExportIndex {
    compute_export_index_with_roots(python, token, file, &UncachedImportRoots)
}

pub fn compute_export_index_with_roots(
    python: &dyn PythonSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    roots: &dyn PythonImportRoots,
) -> ExportIndex {
    let mut index = ExportIndex::empty();
    let mut events = Vec::new();
    let declarations = python.top_level_declarations(file);
    collect_local_export_events(
        declarations.iter(),
        |code_unit| {
            python
                .ranges(code_unit)
                .iter()
                .map(|range| range.start_byte)
                .max()
                .unwrap_or(usize::MAX)
        },
        &mut events,
    );

    let imports = python.import_info_of(token, file);
    collect_reexport_events_from_imports(python, file, &imports, &mut events, &mut index, roots);

    finish_export_index(events, index)
}

pub fn export_index_from_file_facts_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    facts: &dyn IndexedFileFacts,
    module_name: &str,
    roots: &dyn PythonImportRoots,
) -> ExportIndex {
    let mut index = ExportIndex::empty();
    let mut events = Vec::new();
    collect_local_export_events(
        facts.top_level_declarations().iter(),
        |code_unit| {
            facts
                .declaration_ranges(code_unit)
                .into_iter()
                .flatten()
                .map(|range| range.start_byte)
                .max()
                .unwrap_or(usize::MAX)
        },
        &mut events,
    );

    if !facts
        .top_level_declarations()
        .iter()
        .any(CodeUnit::is_module)
        && let Some(identifier) = module_name.rsplit('.').next()
        && !identifier.is_empty()
        && !identifier.starts_with('_')
    {
        events.push((
            0,
            identifier.to_string(),
            ExportEntry::Local {
                local_name: identifier.to_string(),
            },
        ));
    }

    collect_reexport_events_from_imports(
        python,
        file,
        facts.imports(),
        &mut events,
        &mut index,
        roots,
    );

    finish_export_index(events, index)
}

fn collect_local_export_events<'a>(
    declarations: impl IntoIterator<Item = &'a CodeUnit>,
    mut start_byte: impl FnMut(&CodeUnit) -> usize,
    events: &mut Vec<(usize, String, ExportEntry)>,
) -> HashSet<String> {
    let mut local_names = HashSet::default();
    for code_unit in declarations {
        let identifier = code_unit.identifier().trim();
        if identifier.is_empty() {
            continue;
        }
        local_names.insert(identifier.to_string());
        events.push((
            start_byte(code_unit),
            identifier.to_string(),
            ExportEntry::Local {
                local_name: identifier.to_string(),
            },
        ));
    }
    local_names
}

fn finish_export_index(
    mut events: Vec<(usize, String, ExportEntry)>,
    mut index: ExportIndex,
) -> ExportIndex {
    events.sort_by_key(|(start_byte, _, _)| *start_byte);
    for (_, exported_name, entry) in events {
        index.exports_by_name.insert(exported_name, entry);
    }
    index
}

fn collect_reexport_events_from_imports(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    events: &mut Vec<(usize, String, ExportEntry)>,
    index: &mut ExportIndex,
    roots: &dyn PythonImportRoots,
) {
    for import in imports {
        if import
            .path
            .as_ref()
            .is_none_or(|path| !path.lexical_scopes.is_empty())
        {
            continue;
        }
        record_single_reexport_event(python, file, import, events, index, roots);
    }
}

fn record_single_reexport_event(
    python: &dyn PythonSource,
    file: &ProjectFile,
    import: &ImportInfo,
    events: &mut Vec<(usize, String, ExportEntry)>,
    index: &mut ExportIndex,
    roots: &dyn PythonImportRoots,
) {
    let Some(PythonImportDetails::FromImport {
        module,
        name,
        alias,
        wildcard,
    }) = python_import_details(import)
    else {
        return;
    };
    let start_byte = import
        .path
        .as_ref()
        .map(|path| path.declaration_start_byte)
        .unwrap_or(usize::MAX);
    let resolved_module = if module.starts_with('.') {
        resolve_python_module_specifier_with_roots(python.project(), file, &module, roots)
            .unwrap_or_else(|| module.clone())
    } else {
        module.clone()
    };

    if resolved_module.is_empty() {
        return;
    }

    if wildcard {
        index.reexport_stars.push(ReexportStar {
            module_specifier: resolved_module,
        });
        return;
    }
    let exported_name = alias.unwrap_or(name.clone());
    events.push((
        start_byte,
        exported_name,
        ExportEntry::ReexportedNamed {
            module_specifier: resolved_module,
            imported_name: name,
        },
    ));
}

pub fn import_binder_from_imports(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> ImportBinder {
    import_binder_from_imports_with_roots(python, file, imports, &UncachedImportRoots)
}

pub fn import_binder_from_imports_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
) -> ImportBinder {
    let mut binder = ImportBinder::empty();
    apply_imports_to_bindings(python, file, imports, roots, &mut binder.bindings);
    binder
}

pub(crate) fn apply_imports_to_bindings(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
    bindings: &mut HashMap<String, ImportBinding>,
) {
    for import in imports {
        if let Some(PythonImportDetails::FromImport {
            module,
            wildcard: true,
            ..
        }) = python_import_details(import)
        {
            let resolved =
                resolve_python_module_specifier_with_roots(python.project(), file, &module, roots)
                    .unwrap_or(module);
            if resolved.is_empty() {
                continue;
            }
            if matches!(
                resolve_module_code_unit_outcome_with_roots(python, Some(file), &resolved, roots,),
                ModuleLookupOutcome::Withheld
            ) {
                for (local_name, entry) in bindings.iter_mut() {
                    *entry = ImportBinding {
                        module_specifier: resolved.clone(),
                        namespace_imported_module: None,
                        kind: ImportKind::Named,
                        imported_name: Some(local_name.clone()),
                    };
                }
                continue;
            }
        }
        bindings.extend(import_bindings_from_imports_with_roots(
            python,
            file,
            std::slice::from_ref(import),
            roots,
        ));
    }
}

/// Resolve each structured import without collapsing repeated local names.
///
/// Candidate discovery needs every lexical binding. The ordinary binder keeps
/// one effective binding for simple lookups.
pub fn import_bindings_from_imports(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> Vec<(String, ImportBinding)> {
    import_bindings_from_imports_with_roots(python, file, imports, &UncachedImportRoots)
}

pub fn import_bindings_from_imports_with_roots(
    python: &dyn PythonSource,
    file: &ProjectFile,
    imports: &[ImportInfo],
    roots: &dyn PythonImportRoots,
) -> Vec<(String, ImportBinding)> {
    let mut bindings = Vec::new();

    for import in imports {
        let Some(details) = python_import_details(import) else {
            continue;
        };
        match details {
            PythonImportDetails::Import { module, alias } => {
                let local_name = python_namespace_binding_name(import, alias.as_deref(), &module);
                let module_specifier =
                    python_namespace_binding_module(import, alias.as_deref(), &module);
                bindings.push((
                    local_name,
                    ImportBinding {
                        module_specifier,
                        namespace_imported_module: Some(module),
                        kind: ImportKind::Namespace,
                        imported_name: None,
                    },
                ));
            }
            PythonImportDetails::FromImport {
                module,
                name,
                wildcard,
                ..
            } => {
                let resolved_module = if module.starts_with('.') {
                    resolve_python_module_specifier_with_roots(
                        python.project(),
                        file,
                        &module,
                        roots,
                    )
                    .unwrap_or_else(|| module.clone())
                } else {
                    module.clone()
                };
                if resolved_module.is_empty() {
                    continue;
                }
                if wildcard {
                    // A glob import introduces each public declaration as a
                    // real local binding. Expand it from the structured module
                    // declarations so constructor and receiver inference can
                    // resolve the same names Python places in the namespace.
                    bindings.extend(
                        public_declarations_in_module_with_roots(
                            python,
                            file,
                            &resolved_module,
                            roots,
                        )
                        .into_iter()
                        .map(|declaration| {
                            let name = declaration.identifier().to_string();
                            (
                                name.clone(),
                                ImportBinding {
                                    module_specifier: resolved_module.clone(),
                                    namespace_imported_module: None,
                                    kind: ImportKind::Named,
                                    imported_name: Some(name),
                                },
                            )
                        }),
                    );
                    continue;
                }
                // Non-wildcard from-imports always populate `identifier`
                // as `alias ?? name` (see `python_import_details`), so
                // `local_name()` reproduces the same alias-first fallback
                // without re-deriving it here.
                let local_name = import
                    .local_name()
                    .map(str::to_string)
                    .unwrap_or_else(|| name.clone());
                let module_candidate = format!("{resolved_module}.{name}");
                let module_specifier = match decide_named_from_import(
                    python,
                    file,
                    &resolved_module,
                    &name,
                    None,
                    roots,
                ) {
                    NamedFromImportDecision::Exported(exported)
                        if !exported.is_empty() && exported.iter().all(CodeUnit::is_module) =>
                    {
                        let mut paths = exported.iter().map(CodeUnit::fq_segment_texts);
                        let path = paths.next().expect("non-empty exported modules");
                        paths
                            .all(|candidate| candidate == path)
                            .then(|| path.join("."))
                    }
                    NamedFromImportDecision::Submodule(_)
                    | NamedFromImportDecision::SubmoduleWithheld => Some(module_candidate),
                    _ => None,
                };
                if let Some(module_specifier) = module_specifier {
                    bindings.push((
                        local_name,
                        ImportBinding {
                            module_specifier,
                            namespace_imported_module: None,
                            kind: ImportKind::Namespace,
                            imported_name: None,
                        },
                    ));
                    continue;
                }
                bindings.push((
                    local_name,
                    ImportBinding {
                        module_specifier: resolved_module,
                        namespace_imported_module: None,
                        kind: ImportKind::Named,
                        imported_name: Some(name),
                    },
                ));
            }
        }
    }

    bindings
}

fn public_declarations_in_module_with_roots(
    python: &dyn PythonSource,
    importer: &ProjectFile,
    module_fq: &str,
    roots: &dyn PythonImportRoots,
) -> Vec<CodeUnit> {
    let Some(module_code_unit) =
        resolve_module_code_unit_with_roots(python, Some(importer), module_fq, roots)
    else {
        return Vec::new();
    };
    python
        .direct_children(&module_code_unit)
        .into_iter()
        .filter(|code_unit| !code_unit.identifier().starts_with('_'))
        .collect()
}

pub fn render_skeleton_recursive(
    index: &dyn CodeUnitIndex,
    code_unit: &CodeUnit,
    indent: &str,
    header_only: bool,
    out: &mut String,
) {
    enum Work {
        Declaration(CodeUnit, String),
        Elision(String),
    }
    let mut stack = vec![Work::Declaration(code_unit.clone(), indent.to_string())];
    while let Some(work) = stack.pop() {
        let Work::Declaration(unit, indent) = work else {
            let Work::Elision(indent) = work else {
                unreachable!()
            };
            out.push_str(&indent);
            out.push_str("[...]\n");
            continue;
        };
        if !unit.is_module()
            && !unit.is_file_scope()
            && let Some(signature) = index.signatures(&unit).first()
        {
            // A property's declaration label is callable-shaped, but the
            // skeleton has always displayed its header as a field.
            let signature = if unit.is_field() {
                signature.strip_suffix(" ...").unwrap_or(signature)
            } else {
                signature
            };
            for line in signature.lines() {
                out.push_str(&indent);
                out.push_str(line);
                out.push('\n');
            }
        }
        let children = index.direct_children(&unit);
        let child_indent = format!("{indent}  ");
        if header_only && children.iter().any(|child| !child.is_field()) {
            stack.push(Work::Elision(child_indent.clone()));
        }
        for child in children
            .into_iter()
            .rev()
            .filter(|child| !header_only || child.is_field())
        {
            stack.push(Work::Declaration(child, child_indent.clone()));
        }
    }
}

#[cfg(test)]
mod unknown_root_candidate_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::project::TestProject;

    fn fixture() -> (tempfile::TempDir, Arc<dyn Project>, PythonModuleSpellings) {
        let root = tempfile::tempdir().unwrap();
        for (path, source) in [
            (
                "a/pyproject.toml",
                "[tool.setuptools.packages.find]\nwhere=['src']\n",
            ),
            ("a/src/pkg/__init__.py", ""),
            ("a/src/pkg/target.py", "VALUE = 1\n"),
            ("b/pyproject.toml", "[broken"),
            ("b/src/pkg/__init__.py", ""),
            ("b/src/pkg/target.py", "VALUE = 2\n"),
            ("a/src/pkg/c.py", "VALUE = 1\n"),
            ("a/src/pkg/c/__init__.py", ""),
            ("a/src/pkg/c/pyproject.toml", "[broken"),
        ] {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, source).unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root.path(), Language::Python));
        let files = [
            "a/src/pkg/__init__.py",
            "a/src/pkg/target.py",
            "b/src/pkg/__init__.py",
            "b/src/pkg/target.py",
            "a/src/pkg/c.py",
            "a/src/pkg/c/__init__.py",
        ]
        .into_iter()
        .map(|path| ProjectFile::new(root.path(), path));
        let spellings = PythonModuleSpellings::build(files, Arc::clone(&project));
        (root, project, spellings)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: unrelated unknown roots cannot hide a nearer selected Python package"
    )]
    fn nearest_known_root_survives_unknown_sibling() {
        let (root, _, spellings) = fixture();
        let importer = ProjectFile::new(root.path(), "a/src/client.py");
        let found = python_module_file_under_source_root_with_roots(
            &spellings,
            &importer,
            "pkg.target",
            &UncachedImportRoots,
        );
        assert_eq!(found.unwrap().rel_path(), Path::new("a/src/pkg/target.py"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an outside importer cannot choose around an unknown Python root"
    )]
    fn outside_roots_remains_unknown() {
        let (root, _, spellings) = fixture();
        let importer = ProjectFile::new(root.path(), "client.py");
        assert!(
            python_module_file_under_source_root_with_roots(
                &spellings,
                &importer,
                "pkg.target",
                &UncachedImportRoots,
            )
            .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an importer inside an unknown Python root stays unresolved"
    )]
    fn importer_inside_unknown_root_remains_unknown() {
        let (root, _, spellings) = fixture();
        let importer = ProjectFile::new(root.path(), "b/src/client.py");
        assert!(
            python_module_file_under_source_root_with_roots(
                &spellings,
                &importer,
                "pkg.target",
                &UncachedImportRoots,
            )
            .is_none()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: an unknown package contender cannot be hidden by a module contender"
    )]
    fn unknown_package_and_module_remain_ambiguous() {
        let (root, _, spellings) = fixture();
        let importer = ProjectFile::new(root.path(), "a/src/client.py");
        assert_eq!(spellings.suffix_candidates("pkg.c").len(), 2);
        assert_eq!(spellings.exact_contenders("c").len(), 2);
        assert!(
            python_module_file_under_source_root_with_roots(
                &spellings,
                &importer,
                "pkg.c",
                &UncachedImportRoots,
            )
            .is_none()
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21881: initializer contenders include each possible import root"
    )]
    fn root_initializers_are_exact_contenders() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        for path in ["__init__.py", "src/__init__.py", "src/__init__.pyi"] {
            std::fs::write(root.path().join(path), "").unwrap();
        }
        let project: Arc<dyn Project> = Arc::new(TestProject::new(root.path(), Language::Python));
        let files = ["__init__.py", "src/__init__.py", "src/__init__.pyi"]
            .into_iter()
            .map(|path| ProjectFile::new(root.path(), path));
        let spellings = PythonModuleSpellings::build(files, project);
        let contenders = spellings.exact_contenders("__init__");
        assert_eq!(contenders.len(), 3, "{contenders:?}");
        assert_eq!(
            contenders
                .iter()
                .filter(|item| item.source_root == Path::new("src"))
                .count(),
            2
        );
    }
}
