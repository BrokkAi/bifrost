use crate::analyzer::code_unit_index::CodeUnitIndex;
use crate::analyzer::model::{CodeUnit, ImportInfo, ProjectFile};
use crate::analyzer::query_token::QueryToken;
use crate::cancellation::CancellationToken;
use crate::compact_graph::{CompactRows, CompactRowsBuilder, normalize_indexed_edges};
use crate::hash::{HashMap, HashSet};
use std::any::Any;
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rayon::prelude::*;

use serde_json::Value;

pub trait CapabilityProvider: Any {
    fn as_any(&self) -> &dyn Any;
}

/// File-local facts consumed together while constructing the coarse direct
/// dependency graph.
///
/// `contains_tests` is optional so providers without a bulk test-classification
/// projection can retain their existing per-file fallback. Tree-sitter-backed
/// providers populate it from the same persisted blob metadata read that
/// supplies their import facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDependencyFacts {
    pub imports: Vec<ImportInfo>,
    pub contains_tests: Option<bool>,
}

/// A workspace import whose target could not be completely resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WorkspaceImportGap {
    pub cause: WorkspaceImportGapCause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkspaceImportGapCause {
    UnresolvedInKotlinPackage,
    StaticKotlinMember,
    KotlinPackageStar,
    TypeMemberStar,
    ScalaToKotlinUnsupported,
    RustImportSummaryUncertified,
    RustImportResolutionNotPrepared,
    RustImportResolutionIncomplete,
    RustImportOperationUnavailable,
    PythonImportRootUnavailable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceImportedUnits {
    pub units: HashSet<CodeUnit>,
    pub gaps: Vec<WorkspaceImportGap>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceImportedFiles {
    pub files: HashSet<ProjectFile>,
    pub gaps: Vec<WorkspaceImportGap>,
}

/// Structured direct file dependencies contributed outside ordinary imports.
///
/// `complete` belongs to the relation set rather than to cancellation. A
/// provider may know useful edges while lacking enough build-model evidence to
/// prove that it found every edge; callers must preserve those edges without
/// publishing the result as a complete cached graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdditionalFileDependencies {
    /// Optional structured cause when membership discovery cannot close this set.
    pub membership_cause: Option<CSharpCompilationMembershipOpenCause>,
    pub dependencies: HashMap<ProjectFile, HashSet<ProjectFile>>,
    pub complete: bool,
}

/// Discovery evidence for exhaustive C# source-to-compilation membership.
/// This is process-local evidence, not a persisted compilation fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSharpCompilationMembershipCompleteness {
    Complete,
    Open(CSharpCompilationMembershipOpenCause),
}

impl CSharpCompilationMembershipCompleteness {
    pub fn cause(self) -> Option<CSharpCompilationMembershipOpenCause> {
        match self {
            Self::Complete => None,
            Self::Open(cause) => Some(cause),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CSharpCompilationMembershipOpenCause {
    DirectoryOmitted,
    /// A project file the listing omitted and configuration capture did not
    /// read. The reason is that omission's typed cause. The file is unknown,
    /// not missing.
    ProjectFileUnknown(crate::analyzer::project::WorkspaceFileOmissionReason),
    ListingUnavailable,
}

/// One structured name lookup performed while resolving a file's imports.
/// Candidate invalidation is indexed by the consulted file and looked-up name
/// so a content edit can invalidate only importers whose resolution consulted
/// the changed binding. The name `*` is reserved for a glob-surface lookup.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImportLookupDependency {
    pub import_ordinal: u32,
    pub consulted_file: ProjectFile,
    pub name: String,
}

/// Positive and negative structured lookups used to resolve one importer's
/// file edges. Missing module keys let a newly appearing module invalidate
/// imports that could not resolve before it existed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportResolutionDependencies {
    pub lookups: Vec<ImportLookupDependency>,
    pub missing_module_path_keys: Vec<(u32, String)>,
}

/// One effective Rust name binding in a source file's module surface.
///
/// These rows are computed only for changed files and persisted relationally
/// so the import graph can compare old and new lookup surfaces without
/// retaining a workspace-sized Rust index in memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImportGraphBindingSurface {
    pub module_path: String,
    pub name: String,
    pub namespace: String,
    pub visibility_kind: String,
    pub visibility_scope: String,
    pub origin_file: ProjectFile,
    pub origin_module_path: String,
    pub origin_name: String,
    pub route_files: Vec<ProjectFile>,
}

/// Fixed-width fingerprints of the structured inputs to one file's effective
/// import bindings. These are cache identities, not serialized fact bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportGraphInputDigests {
    pub binding_surface: [u8; 32],
    pub import_rows: [u8; 32],
}

/// Target-file edges with structured provenance values for each target.
pub type ImportedFileEdgeTargets = HashMap<ProjectFile, Vec<Value>>;

/// File targets resolved for one import statement. Providers with complete
/// candidate dependencies emit these separately so an edit can replace only
/// the statements whose lookup routes consulted the changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedFileEdgeFacts {
    pub import_ordinal: u32,
    pub edges: ImportedFileEdgeTargets,
}

/// A durable limitation on the import edges of a single source file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportSourceGap {
    pub kind: ImportSourceGapKind,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub candidates: Option<Vec<String>>,
}

// Unlike Serde's default for Option fields, this requires the key to be
// present while still accepting an explicit null value.
fn deserialize_required_option<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(deserializer)
}

#[cfg(test)]
mod import_source_gap_tests {
    use super::{ImportSourceGap, ImportSourceGapKind};

    #[test]
    fn candidates_key_is_required_but_can_be_null() {
        assert!(serde_json::from_str::<ImportSourceGap>(r#"{"kind":"DynamicRequire"}"#).is_err());
        let gap: ImportSourceGap =
            serde_json::from_str(r#"{"kind":"DynamicRequire","candidates":null}"#).unwrap();
        assert_eq!(gap.kind, ImportSourceGapKind::DynamicRequire);
        assert_eq!(gap.candidates, None);
    }

    #[cfg(unix)]
    #[test]
    fn literal_backslash_gap_path_is_not_lossily_encoded() {
        use super::import_gap_path;
        assert!(import_gap_path(std::path::Path::new("src\\a.ts")).is_none());
        assert_eq!(
            import_gap_path(std::path::Path::new("src/a.ts")).as_deref(),
            Some("src/a.ts")
        );
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum ImportSourceGapKind {
    DynamicRequire,
    LoaderIdentityUnproven,
    ConfigIndeterminate,
    CompetingTarget,
}

/// Whether a wire path is a canonical, lossless workspace-relative path.
pub fn is_valid_gap_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\0', '\\'])
        && !crate::path_utils::has_drive_letter_prefix(path)
        && crate::path_utils::normalize_relative_path_from(
            std::path::Path::new(""),
            std::path::Path::new(path),
        )
        .is_some_and(|normalized| {
            crate::path_utils::workspace_relative_slash_path(&normalized) == path
        })
}

/// Convert a source path without silently changing literal path characters.
pub fn import_gap_path(path: &std::path::Path) -> Option<String> {
    let raw = path.to_str()?;
    if cfg!(unix) && raw.contains('\\') {
        return None;
    }
    let normalized = crate::path_utils::workspace_relative_slash_path(path);
    is_valid_gap_path(&normalized).then_some(normalized)
}

/// Validate the canonical persisted gap representation.
pub fn validate_import_source_gaps(gaps: &[ImportSourceGap]) -> bool {
    !gaps.is_empty()
        && !gaps.windows(2).any(|pair| pair[0] >= pair[1])
        && gaps.iter().all(|gap| {
            (gap.kind != ImportSourceGapKind::DynamicRequire || gap.candidates.is_none())
                && (gap.kind != ImportSourceGapKind::CompetingTarget
                    || gap
                        .candidates
                        .as_ref()
                        .is_some_and(|paths| paths.len() >= 2))
                && gap.candidates.as_ref().is_none_or(|paths| {
                    paths.iter().all(|path| is_valid_gap_path(path))
                        && !paths.windows(2).any(|pair| pair[0] >= pair[1])
                })
        })
}

/// Completeness of the facts for one visited file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFileCompleteness {
    Complete,
    CompleteWithGaps,
    Partial,
}

/// Outcome of a streamed import-facts request. Only Unsupported permits a
/// caller to use its fallback, and it must not follow a visit.
///
/// `Incomplete` and `Failed` are reserved for real execution stops (a file
/// whose facts could not be computed at all). A permanent per-file evidence
/// gap is not a stop: the provider visits every file at the tier its own
/// evidence proves and reports `CompleteWithGaps` for that file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportEdgeFactsVisit {
    Unsupported,
    Complete,
    /// Rust import resolution has not been prepared; no files were visited.
    NotPrepared,
    /// All requested files were visited; at least one was partial.
    Partial,
    /// Files before this index were visited in input order. The provider
    /// computes a file's facts completely before visiting it, so the file at
    /// this index and the remaining suffix have not been visited.
    Incomplete {
        first_unfinished: usize,
    },
    /// A StoreFailure has already been recorded; do not add a Provider cause.
    Failed {
        first_unfinished: usize,
    },
}

impl AdditionalFileDependencies {
    pub fn complete(dependencies: HashMap<ProjectFile, HashSet<ProjectFile>>) -> Self {
        Self {
            dependencies,
            complete: true,
            membership_cause: None,
        }
    }

    pub fn incomplete(dependencies: HashMap<ProjectFile, HashSet<ProjectFile>>) -> Self {
        Self {
            dependencies,
            complete: false,
            membership_cause: None,
        }
    }
}

impl<T: Any> CapabilityProvider for T {
    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Wrap a freshly built imported set without charging it.
pub fn uncharged_imported_code_units(
    build: impl FnOnce() -> HashSet<CodeUnit>,
) -> Arc<crate::retention_budget::Accounted<HashSet<CodeUnit>>> {
    Arc::new(crate::retention_budget::Accounted::uncharged(build()))
}

/// Opaque state scoped to one direct-importer walk.
pub type ImportWalkContext = Arc<dyn Any + Send + Sync>;

thread_local! {
    static IMPORT_WALK_CONTEXTS: std::cell::RefCell<Vec<Vec<ImportWalkContext>>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Install a walk's contexts while a candidate and its nested captures run.
pub fn with_import_walk_contexts<T>(contexts: &[ImportWalkContext], f: impl FnOnce() -> T) -> T {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            IMPORT_WALK_CONTEXTS.with(|stack| {
                stack
                    .borrow_mut()
                    .pop()
                    .expect("import walk context stack underflow");
            });
        }
    }
    IMPORT_WALK_CONTEXTS.with(|stack| stack.borrow_mut().push(contexts.to_vec()));
    let _guard = Guard;
    f()
}

/// Find this provider's state in the current candidate walk.
pub fn current_import_walk_context<T: Any + Send + Sync>() -> Option<Arc<T>> {
    IMPORT_WALK_CONTEXTS.with(|stack| {
        stack.borrow().last().and_then(|contexts| {
            contexts
                .iter()
                .find_map(|context| Arc::clone(context).downcast::<T>().ok())
        })
    })
}

pub trait ImportAnalysisProvider: Send + Sync {
    /// Prepare lazy state shared only by this importer walk.
    fn import_walk_contexts(
        &self,
        _files: &[ProjectFile],
        _cancellation: &CancellationToken,
    ) -> Vec<ImportWalkContext> {
        Vec::new()
    }

    /// Shared, not owned: every memoizing implementation already stores the set
    /// behind an `Arc` in its per-file cache, and the hottest consumers only
    /// read it (a membership test in candidate discovery, a projection to
    /// source files in the reverse-import index). Returning the `Arc` removes a
    /// whole-set clone per cache hit and per insert.
    fn imported_code_units_of(
        &self,
        file: &ProjectFile,
    ) -> Arc<crate::retention_budget::Accounted<HashSet<CodeUnit>>>;
    fn referencing_files_of(&self, file: &ProjectFile) -> HashSet<ProjectFile>;

    /// Return import-reachable candidates beyond the confirmed importers.
    /// A fully qualified reference with no import remains a known gap (#19803).
    fn extra_possible_referencing_files_of(&self, _file: &ProjectFile) -> HashSet<ProjectFile> {
        HashSet::default()
    }

    /// Return each target's workspace importers and whether the batch completed.
    ///
    /// A depth-bounded caller already knows both sets and must not be forced to
    /// initialize a provider's whole-workspace reverse index once per target.
    /// Providers with a structured batch representation can override this.
    /// The bool reports cancellation and provider-detected incompleteness.
    /// Read incompleteness is recorded in the query scope; callers needing a
    /// call-local verdict must capture that scope separately. The default
    /// preserves the file-at-a-time result and reports cancellation only.
    fn referencing_files_of_targets(
        &self,
        targets: &HashSet<ProjectFile>,
        cancellation: &CancellationToken,
    ) -> (HashMap<ProjectFile, HashSet<ProjectFile>>, bool) {
        let mut referencing = HashMap::default();
        for target in targets {
            if cancellation.is_cancelled() {
                return (referencing, false);
            }
            referencing.insert(target.clone(), self.referencing_files_of(target));
        }
        (referencing, !cancellation.is_cancelled())
    }

    /// Return import facts for a group of files without requiring each caller
    /// to hydrate a complete per-file analyzer state. `None` preserves the
    /// existing file-at-a-time behavior for providers without a bulk read model.
    fn import_infos_for_files(
        &self,
        _files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<ImportInfo>>> {
        None
    }

    /// Read package metadata without loading imports.
    fn import_packages_for_files(
        &self,
        _files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, String>> {
        None
    }

    /// Find a superset for each package segment, using one request-local universe.
    fn jvm_import_segment_candidates(
        &self,
        _segments: &[Vec<String>],
        _inventory: &[ProjectFile],
        _cancellation: &CancellationToken,
    ) -> Option<(HashSet<ProjectFile>, bool)> {
        None
    }

    /// Read structured package and import facts for a set of files.
    fn package_import_facts_for_files(
        &self,
        _files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, (String, Vec<ImportInfo>)>> {
        None
    }

    /// Return the file-local facts needed by coarse dependency-graph
    /// construction in one batch.
    ///
    /// The default preserves providers that only expose bulk imports. A
    /// provider with persisted test classification should override this so a
    /// reverse walk does not rehydrate one file state per reached graph node.
    fn file_dependency_facts_for_files(
        &self,
        files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, FileDependencyFacts>> {
        self.import_infos_for_files(files).map(|infos| {
            infos
                .into_iter()
                .map(|(file, imports)| {
                    (
                        file,
                        FileDependencyFacts {
                            imports,
                            contains_tests: None,
                        },
                    )
                })
                .collect()
        })
    }

    /// Whether this provider can produce complete structured negative and
    /// positive import lookup dependencies for every source it analyzes.
    fn has_complete_import_resolution_dependencies(&self) -> bool {
        false
    }

    /// Stable module-path keys backed or declared by this source. They are
    /// used only to match persisted missing-module lookups after source-set
    /// changes.
    fn import_graph_module_path_keys_for_files(
        &self,
        _files: &[ProjectFile],
    ) -> Option<HashMap<ProjectFile, Vec<String>>> {
        None
    }

    /// Return the current structured module-level binding surface for the
    /// selected files. Incremental providers use this to invalidate only the
    /// names whose bindings changed after a source edit.
    fn import_graph_binding_surfaces_for_files(
        &self,
        _files: &[ProjectFile],
        _cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, Vec<ImportGraphBindingSurface>>> {
        None
    }

    /// Return per-file hashes of the structured declarations/routes and import
    /// binders that can affect the file's import-graph surface. A provider that
    /// cannot prove completeness returns None, selecting conservative refresh.
    fn import_graph_input_digests_for_files(
        &self,
        _files: &[ProjectFile],
        _cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, ImportGraphInputDigests>> {
        None
    }

    /// Return complete structured candidate dependencies for each importer.
    /// Providers without this evidence return None; callers can still build
    /// correct edges, but must use conservative full invalidation when those
    /// providers' source contents or source sets change.
    fn import_resolution_dependencies_for_files(
        &self,
        _files: &[ProjectFile],
        _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        _cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, ImportResolutionDependencies>> {
        None
    }

    /// Resolve structured import edges while retaining the source import
    /// ordinal. `selected_ordinals` lists imports to resolve for files whose
    /// other import rows will be carried forward; files absent from that map
    /// are resolved in full. Unsupported permits a conservative fallback and
    /// guarantees no visits; Incomplete reports unfinished evidence without
    /// falling back, even when earlier visits succeeded. Providers that can
    /// prove a lower tier for some files visit every file and report Partial
    /// with per-file completeness instead of stopping.
    fn for_each_import_edge_facts_from_infos(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&CancellationToken>,
        visit: &mut dyn FnMut(
            &ProjectFile,
            Vec<ImportedFileEdgeFacts>,
            ImportFileCompleteness,
        ) -> bool,
    ) -> ImportEdgeFactsVisit {
        if !selected_ordinals.is_empty() {
            return ImportEdgeFactsVisit::Unsupported;
        }
        match self.for_each_imported_file_edges_from_infos(
            files,
            import_infos,
            cancellation,
            &mut |file, edges| {
                visit(
                    file,
                    vec![ImportedFileEdgeFacts {
                        import_ordinal: u32::MAX,
                        edges,
                    }],
                    ImportFileCompleteness::Complete,
                )
            },
        ) {
            Some(()) => ImportEdgeFactsVisit::Complete,
            None => ImportEdgeFactsVisit::Unsupported,
        }
    }

    /// Visit import facts together with durable source-specific gaps.
    #[allow(clippy::type_complexity)]
    fn for_each_import_edge_facts_from_infos_with_gaps(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&CancellationToken>,
        visit: &mut dyn FnMut(
            &ProjectFile,
            Vec<ImportedFileEdgeFacts>,
            Vec<ImportSourceGap>,
            ImportFileCompleteness,
        ) -> bool,
    ) -> ImportEdgeFactsVisit {
        self.for_each_import_edge_facts_from_infos(
            files,
            import_infos,
            selected_ordinals,
            cancellation,
            &mut |file, facts, completeness| visit(file, facts, Vec::new(), completeness),
        )
    }

    /// Recompute only the candidate dependencies for selected import
    /// ordinals. The default is conservative: it can only provide all facts
    /// when the caller did not select a subset.
    fn import_resolution_dependencies_for_ordinals(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        selected_ordinals: &HashMap<ProjectFile, Vec<u32>>,
        cancellation: Option<&CancellationToken>,
    ) -> Option<HashMap<ProjectFile, ImportResolutionDependencies>> {
        if !selected_ordinals.is_empty() {
            return None;
        }
        self.import_resolution_dependencies_for_files(files, import_infos, cancellation)
    }

    /// Return structured direct file dependencies that are not represented by
    /// ordinary import facts.
    ///
    /// Rust external-module declarations are the motivating case: `mod x;`
    /// makes the declaring file depend on `x.rs`, but it is neither a `use`
    /// declaration nor an `extern crate` declaration. Providers should return
    /// `None` when cancellation prevents a complete answer; callers must not
    /// cache that prefix as a complete graph.
    fn additional_direct_file_dependencies(
        &self,
        _files: &[ProjectFile],
        _cancellation: &CancellationToken,
    ) -> Option<AdditionalFileDependencies> {
        Some(AdditionalFileDependencies::complete(HashMap::default()))
    }

    /// The files this language's resolver picks for an import, probed against
    /// an endpoint's regular-file view. `None` means the language does not
    /// resolve this import here. Callers add these files to their own
    /// selection rather than replacing it.
    fn import_target_paths(
        &self,
        _file: &ProjectFile,
        _import: &ImportInfo,
        _is_file: &dyn Fn(&Path) -> bool,
    ) -> Option<Vec<PathBuf>> {
        None
    }

    /// The file's import facts, which fall through to the import-tier store
    /// read when nothing retained answers. Crossing that tier is only cheap
    /// under an open request scope, so the caller proves one is open by
    /// passing a [`QueryToken`] (issue #2423).
    fn import_info_of(&self, _token: QueryToken<'_>, _file: &ProjectFile) -> Vec<ImportInfo> {
        Vec::new()
    }

    /// Return the complete, unbounded import set for `file` when the provider
    /// can prove that its source-owned import publication is available.
    /// `Some(Vec::new())` is an authoritative import-free file; `None` means
    /// that the file's import facts are unavailable and must not be treated as
    /// an empty set.  The legacy [`Self::import_info_of`] method intentionally
    /// retains its recovery semantics for callers that cannot preserve this
    /// distinction.
    fn import_info_of_checked(
        &self,
        _token: QueryToken<'_>,
        _file: &ProjectFile,
    ) -> Option<Vec<ImportInfo>> {
        None
    }

    /// Resolve imported source units from already-loaded import facts. Providers
    /// that cannot do this cheaply return `None` and use `imported_code_units_of`.
    fn imported_code_units_from_infos(
        &self,
        _file: &ProjectFile,
        _imports: &[ImportInfo],
    ) -> Option<Arc<HashSet<CodeUnit>>> {
        None
    }

    /// Resolve all imports in a file while preserving workspace gaps.
    /// The default uses the provider's whole-file route so its read receipts,
    /// including dependency gaps, are replayed to the caller.
    fn workspace_imported_units_of(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> WorkspaceImportedUnits {
        WorkspaceImportedUnits {
            units: (**self.imported_code_units_of(file)).clone(),
            gaps: Vec::new(),
        }
    }

    /// Resolve units and retain workspace-specific incompleteness.
    fn workspace_imported_units_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> WorkspaceImportedUnits {
        WorkspaceImportedUnits {
            units: self
                .imported_code_units_from_infos(file, imports)
                .map(|units| (*units).clone())
                .unwrap_or_else(|| (**self.imported_code_units_of(file)).clone()),
            gaps: Vec::new(),
        }
    }

    /// Resolve directly imported project files from already-loaded import facts.
    /// Providers that do not expose file-level edges return `None` and callers
    /// can derive a conservative approximation from imported declarations.
    fn imported_files_from_infos(
        &self,
        _file: &ProjectFile,
        _imports: &[ImportInfo],
    ) -> Option<HashSet<ProjectFile>> {
        None
    }

    /// Resolve file edges together with any workspace-specific resolution gaps.
    /// The default delegates to the existing language-local resolution path.
    fn workspace_imported_files_from_infos(
        &self,
        file: &ProjectFile,
        imports: &[ImportInfo],
    ) -> WorkspaceImportedFiles {
        WorkspaceImportedFiles {
            files: self
                .imported_files_from_infos(file, imports)
                .unwrap_or_else(|| {
                    self.imported_code_units_from_infos(file, imports)
                        .map(|units| units.iter().map(|unit| unit.source().clone()).collect())
                        .unwrap_or_else(|| {
                            self.imported_code_units_of(file)
                                .iter()
                                .map(|unit| unit.source().clone())
                                .collect()
                        })
                }),
            gaps: Vec::new(),
        }
    }

    /// Provenance for file edges resolved from these structured import facts.
    /// Providers with richer resolution routes can attach those routes to the
    /// target file; `None` leaves the caller to use the general structured
    /// import facts as provenance.
    fn imported_file_edge_provenance_from_infos(
        &self,
        _file: &ProjectFile,
        _imports: &[ImportInfo],
    ) -> Option<ImportedFileEdgeTargets> {
        None
    }

    /// Resolve each file's imports while streaming results to `visit`, so a
    /// provider can reuse request-scoped resolver state without retaining a
    /// workspace-sized result collection. Return `None` only when unsupported;
    /// in that case `visit` must not have been called. Return `Some(())` after
    /// handling files until the input ends or `visit` returns `false`.
    fn for_each_imported_files_from_infos(
        &self,
        _files: &[ProjectFile],
        _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        _cancellation: Option<&CancellationToken>,
        _visit: &mut dyn FnMut(&ProjectFile, HashSet<ProjectFile>) -> bool,
    ) -> Option<()> {
        None
    }

    /// Stream resolved file edges together with their structured provenance.
    /// The default preserves providers that only expose targets and records
    /// the parsed import facts that were supplied for each importer.
    fn for_each_imported_file_edges_from_infos(
        &self,
        files: &[ProjectFile],
        import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        cancellation: Option<&CancellationToken>,
        visit: &mut dyn FnMut(&ProjectFile, ImportedFileEdgeTargets) -> bool,
    ) -> Option<()> {
        let mut visit_targets = |file: &ProjectFile, targets: HashSet<ProjectFile>| {
            let facts = import_infos.and_then(|infos| infos.get(file)).map_or_else(
                || serde_json::json!({ "kind": "provider_resolved_import_edge" }),
                |imports| {
                    serde_json::json!({
                        "kind": "structured_import_facts",
                        "facts": imports
                    })
                },
            );
            let edges = targets
                .into_iter()
                .map(|target| (target, vec![facts.clone()]))
                .collect();
            visit(file, edges)
        };
        self.for_each_imported_files_from_infos(
            files,
            import_infos,
            cancellation,
            &mut visit_targets,
        )
    }

    /// Whether `source_file` can reference a declaration of `target`. A `true`
    /// is an answer; a `false` is only an absence of evidence, which is why
    /// callers still run the expansion backstop after one. Providers that can
    /// prove the negative override [`Self::import_reachability`] instead and
    /// derive this from it.
    fn could_import_file(
        &self,
        _source_file: &ProjectFile,
        _imports: &[ImportInfo],
        _target: &ProjectFile,
    ) -> bool {
        false
    }

    /// Resolve, in one batch, whatever [`Self::could_import_file`] would look
    /// up once per candidate.
    ///
    /// The shared import-graph candidate walk visits every workspace file, so
    /// a provider that answers each visit with its own store lookup pays that
    /// lookup once per import statement in the workspace -- 397k to 662k
    /// `definition_candidates` round trips inside a single `scan_usages`
    /// query on a 35k-file Rust workspace (#1748). The walk knows its whole
    /// candidate set before it inspects any of it, so this hook lets the
    /// provider enumerate its keys up front and collapse them into batched
    /// reads.
    ///
    /// Doing nothing is always correct: the per-candidate path still answers
    /// exactly as before, just without the shared warm result. Providers whose
    /// per-candidate answer is already file-local (Python, JS/TS, Go, C++)
    /// keep the default.
    fn prefetch_import_targets(
        &self,
        _files: &[ProjectFile],
        _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        _cancellation: &crate::cancellation::CancellationToken,
    ) {
    }

    /// True only when file-dependency prefetch merely warms the memo of the
    /// exact answers computed by the per-file path, without publishing a
    /// separate authoritative index.
    fn prefetch_preserves_point_answers(&self) -> bool {
        false
    }

    /// Batch the definition identities that file-dependency resolution will
    /// consult after import facts have been loaded for a whole workspace.
    ///
    /// This is separate from [`Self::prefetch_import_targets`]: exact usage
    /// candidate discovery and coarse file-edge construction do not
    /// necessarily resolve the same names. Providers whose file resolver is
    /// already path-local keep the no-op default.
    fn prefetch_file_dependency_targets(
        &self,
        _files: &[ProjectFile],
        _import_infos: Option<&HashMap<ProjectFile, Vec<ImportInfo>>>,
        _cancellation: &crate::cancellation::CancellationToken,
    ) {
    }

    /// The three-valued form of [`Self::could_import_file`], which lets a
    /// provider that has a completeness proof retire the caller's backstop.
    ///
    /// The default preserves the historical contract exactly by mapping the
    /// bool spelling's `true` to [`ImportReachability::Reaches`] and its
    /// `false` to [`ImportReachability::Unknown`] -- never to `DoesNotReach`,
    /// because the bool contract never distinguished "no" from "I did not
    /// find one".
    ///
    /// Bridging runs in this direction only. A provider overrides this method
    /// and defines `could_import_file` over it, so the two spellings cannot
    /// drift apart.
    fn import_reachability(
        &self,
        source_file: &ProjectFile,
        imports: &[ImportInfo],
        target: &ProjectFile,
    ) -> ImportReachability {
        if self.could_import_file(source_file, imports, target) {
            ImportReachability::Reaches
        } else {
            ImportReachability::Unknown
        }
    }
}

/// How completely a provider can answer "can `source_file` reference a
/// declaration of `target`?".
///
/// Candidate discovery asks this per (candidate, target) pair and, when it
/// gets no positive answer, materializes every declaration the candidate
/// imports as a recall backstop. For a namespace-import language that
/// expansion is the whole workspace's top-level types per using directive,
/// which is the shape that burned #1194. The backstop exists only because the
/// bool contract could not distinguish a proven "no" from an unproven one.
///
/// A provider must return `DoesNotReach` only from a proof that covers every
/// way its language can name a declaration without importing it. Anything less
/// is `Unknown`: the cost of an unnecessary expansion is time, the cost of a
/// wrong `DoesNotReach` is a missing usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportReachability {
    /// The candidate can reference the target. Accept it without expanding.
    Reaches,
    /// The candidate provably cannot. Reject it without expanding.
    DoesNotReach,
    /// Undecided. The caller runs its own backstop, exactly as before this
    /// verdict existed.
    Unknown,
}

/// Resolve direct project-file edges from structured import facts. Prefer a
/// provider's file-level resolver so imports whose target has no declarations
/// remain visible; otherwise conservatively project resolved declaration
/// identities back to their source files.
pub fn resolve_imported_files_from_infos(
    provider: &dyn ImportAnalysisProvider,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> HashSet<ProjectFile> {
    provider
        .imported_files_from_infos(file, imports)
        .unwrap_or_else(|| {
            if let Some(units) = provider.imported_code_units_from_infos(file, imports) {
                units.iter().map(|unit| unit.source().clone()).collect()
            } else {
                provider
                    .imported_code_units_of(file)
                    .iter()
                    .map(|unit| unit.source().clone())
                    .collect()
            }
        })
}

pub fn build_reverse_import_index<F>(
    files: &[ProjectFile],
    resolve_imported: F,
    parallel: bool,
) -> HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>
where
    F: Fn(&ProjectFile) -> Arc<crate::retention_budget::Accounted<HashSet<CodeUnit>>> + Sync,
{
    build_reverse_file_index(
        files,
        |file| {
            resolve_imported(file)
                .iter()
                .map(|code_unit| code_unit.source().clone())
                .collect::<Vec<_>>()
        },
        parallel,
    )
}

pub type ReverseFileIndex = HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>;

pub fn build_reverse_file_index<F, I>(
    files: &[ProjectFile],
    resolve_targets: F,
    parallel: bool,
) -> HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>
where
    F: Fn(&ProjectFile) -> I + Sync,
    I: IntoIterator<Item = ProjectFile>,
{
    let context = super::carried_context::CarriedContext::current();
    let collect_edges = |file: &ProjectFile| {
        context.run(|| {
            let source = file.clone();
            resolve_targets(file)
                .into_iter()
                .filter_map(move |target| (target != source).then(|| (target, source.clone())))
                .collect::<Vec<_>>()
        })
    };
    let edges: Vec<_> = if parallel {
        files.par_iter().flat_map(collect_edges).collect()
    } else {
        files.iter().flat_map(collect_edges).collect()
    };

    let mut reverse: HashMap<ProjectFile, HashSet<ProjectFile>> = HashMap::default();
    for (target, source) in edges {
        reverse.entry(target).or_default().insert(source);
    }
    reverse
        .into_iter()
        .map(|(file, refs)| (file, Arc::new(refs)))
        .collect()
}

/// `Send + Sync` like its three sibling capabilities: every implementor is an
/// analyzer, and a parallel whole-workspace scan holds the provider across its
/// fan-out (`kotlin_graph`'s edge builder does exactly that).
pub trait TypeAliasProvider: CapabilityProvider + Send + Sync {
    fn is_type_alias(&self, _code_unit: &CodeUnit) -> bool {
        false
    }
}

/// Whether a capability provider classifies `code_unit` as a type alias.
pub fn provider_declares_type_alias(
    provider: Option<&dyn TypeAliasProvider>,
    code_unit: &CodeUnit,
) -> bool {
    provider.is_some_and(|provider| provider.is_type_alias(code_unit))
}

pub trait TestDetectionProvider: CapabilityProvider {}

/// Which slice of the workspace a descendant index covers.
///
/// This is the memo key, and two values is the whole range: the excluded set is
/// a pure function of the analyzer and the file, so every request that asks to
/// leave test files out describes the same index.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DescendantIndexVariant {
    /// Every class-like declaration the analyzer indexes.
    WholeWorkspace,
    /// The declarations whose source file the caller's predicate rejected are
    /// left out. In practice that is a `scan_usages` request with
    /// `include_tests: false`, whose test files the answer would discard anyway.
    ProductionOnly,
}

/// An exclusion decision could not be established. The caller retains the
/// underlying diagnostic; index builders must stop without publishing an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceExclusionUnavailable;

/// A source exclusion decision, with availability preserved across crate boundaries.
pub type SourceExclusionPredicate<'a> =
    dyn Fn(&ProjectFile) -> Result<bool, SourceExclusionUnavailable> + 'a;

/// The request state a whole-workspace descendant-index build needs: the
/// deadline it polls, and the slice of the workspace it covers.
///
/// The two travel together because one loop consumes both -- the per-class loop
/// in [`build_direct_descendant_index_from_candidates`] and, for C++, the
/// per-file include-closure walk beneath it -- and because the slice is the
/// memo key that the deadline's complete-or-nothing rule is applied to.
///
/// The exclusion predicate is supplied by the caller rather than named here.
/// Test classification needs an analyzer (`file_is_test_only` reads a language
/// module index), which this crate must not know about; the closure crossing is
/// the same one the Rust usage walks already use for their `keep_going`
/// predicate. **The predicate must be a pure function of the analyzer and the
/// file.** That is the condition that makes [`DescendantIndexVariant`] a
/// complete key: two requests that both exclude test files must describe the
/// same index, or one would be served the other's. An unavailable decision
/// invalidates the entire build: never cache that index under ProductionOnly.
#[derive(Clone, Copy)]
pub struct DescendantIndexScope<'a> {
    cancellation: &'a CancellationToken,
    excluded_source: Option<&'a SourceExclusionPredicate<'a>>,
}

impl<'a> DescendantIndexScope<'a> {
    /// Every class in the workspace, stopping when `cancellation` says to.
    pub fn whole_workspace(cancellation: &'a CancellationToken) -> Self {
        Self {
            cancellation,
            excluded_source: None,
        }
    }

    /// Every class whose source file `excluded` rejects is left out of the
    /// index entirely -- it is never handed to `get_direct_ancestors`, so the
    /// per-file resolution work behind that call is never charged.
    pub fn excluding_sources(
        cancellation: &'a CancellationToken,
        excluded: &'a SourceExclusionPredicate<'a>,
    ) -> Self {
        Self {
            cancellation,
            excluded_source: Some(excluded),
        }
    }

    pub fn cancellation(&self) -> &'a CancellationToken {
        self.cancellation
    }

    pub fn variant(&self) -> DescendantIndexVariant {
        match self.excluded_source {
            Some(_) => DescendantIndexVariant::ProductionOnly,
            None => DescendantIndexVariant::WholeWorkspace,
        }
    }

    /// The poll predicate for a builder that would rather take a plain
    /// `Fn() -> bool` than a token.
    pub fn keep_going(&self) -> impl Fn() -> bool + use<'_> {
        || !self.cancellation.is_cancelled()
    }

    /// Whether `declaration` belongs in this index.
    pub fn admits(&self, declaration: &CodeUnit) -> Result<bool, SourceExclusionUnavailable> {
        match self.excluded_source {
            Some(excluded) => excluded(declaration.source()).map(|excluded| !excluded),
            None => Ok(true),
        }
    }
}

/// A caller's hierarchy query was stopped. Shared by both traversal directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled;

fn query_within_scope<T>(
    scope: &DescendantIndexScope<'_>,
    query: impl FnOnce() -> T,
) -> Result<T, Cancelled> {
    if scope.cancellation().is_cancelled() {
        Err(Cancelled)
    } else {
        Ok(query())
    }
}

/// One member shape fixed by a platform language specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformInventoryMethod {
    pub name: &'static str,
    pub parameters: &'static [&'static str],
    pub returns: &'static str,
}

/// Language rules for an interface's lookup-only member root.
/// This inventory supplies no nominal inheritance or protected-access proof.
#[derive(Debug)]
pub struct ImplicitInterfaceMembers {
    pub owner: &'static str,
    pub simple_name: &'static str,
    /// Some is a fixed language inventory. None requires exact selected
    /// public instance method authority; it never grants an unknown member.
    pub methods: Option<&'static [PlatformInventoryMethod]>,
    pub declaration: Option<ImplicitMemberDeclarationRules>,
}

/// Optional declaration synthesis supplied by a language specification.
/// Without this rule a lookup root retains the selected member's real owner
/// and modifiers. Java's implicit interface declarations use this rule.
#[derive(Debug)]
pub struct ImplicitMemberDeclarationRules {
    pub visibility: crate::analyzer::structural::resolution::DeclaredVisibility,
    pub is_abstract: bool,
}

/// One declared parameter type of a nominal-family member, resolved and
/// erased (JLS 4.6) from the declaration's own type node.
///
/// Override matching compares these per position (JLS 8.4.2, 8.4.8.1). A type
/// variable of the member's *owner* keeps its index, because a subtype that
/// names the owner with type arguments substitutes them before erasure
/// (`compareTo(T)` in `Comparable<Box>` is `compareTo(Box)`). Any other type
/// variable is replaced by the erasure of its leftmost bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberFamilyParameterType {
    /// A primitive type, by keyword.
    Primitive(String),
    /// A nominal type whose fully qualified name is known.
    Nominal(String),
    /// A nominal type whose identity the analyzer could not establish. It
    /// carries every fully qualified name the language's name tiers could give
    /// the spelling at its use site, strongest first, and the type is one of
    /// them. Two equal lists are the same type, because the tiers pick from a
    /// list by a rule of its inputs; two disjoint lists are different types.
    /// An empty list is a type that could not be read at all.
    Unresolved(Vec<String>),
    Array(Box<MemberFamilyParameterType>),
    /// The owner's type parameter at `index`, with the erasure of its bound.
    OwnerTypeParameter {
        index: usize,
        erasure: Box<MemberFamilyParameterType>,
    },
}

/// The type arguments a subtype's declaration passes to one direct supertype,
/// each as a [`MemberFamilyParameterType`] in the subtype's scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberFamilySupertypeArguments {
    /// The supertype is named raw (or is not generic): its members are erased.
    Raw,
    Arguments(Vec<MemberFamilyParameterType>),
    /// The clause naming the supertype could not be read or singled out.
    Unknown,
}

/// An ancestor whose member declarations the workspace did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadMemberFamilyAncestor {
    pub name: String,
    pub inventory: Option<&'static [PlatformInventoryMethod]>,
}

#[derive(Debug, Default)]
pub struct MemberFamilyAncestors {
    pub resolved: Vec<CodeUnit>,
    pub ambiguous: Vec<Vec<CodeUnit>>,
    pub unread: Vec<UnreadMemberFamilyAncestor>,
}

/// Evidence that a hierarchy query could not close its search boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HierarchyOpenReason {
    /// Existing hierarchy diagnostics, including `HierarchyTruncated` and
    /// `AncestorExternalUnindexed`, retain their consumer-side vocabulary.
    MemberFamily(crate::analyzer::structural::resolution::MemberFamilyReason),
    /// The descendant index could not acquire the evidence needed to fill.
    DescendantIndexUnavailable,
    /// Forward structural-satisfaction coverage (interfaces a type satisfies
    /// without embedding them) is not closed.
    ForwardSatisfactionIncomplete,
    /// Preserve the unread name and any language-specified member inventory.
    UnreadAncestor(UnreadMemberFamilyAncestor),
    /// A descendant index was built, but these candidates' own ancestor
    /// answers are open: any of them may be a descendant of the queried type
    /// through an ancestor the language could not close. The definite edges
    /// beside this reason are still correct.
    OpenAncestorCandidates(Vec<CodeUnit>),
    /// A supertype clause of `declared_by` names `name`, and the language's
    /// type lookup finds no indexed declaration for it: a library type read
    /// from an assembly, for example. When `may_name_indexed` is false the
    /// language proved the clause names a type outside the index, so the
    /// definite edges still name every indexed ancestor; when it is true the
    /// lookup failure proves nothing about indexed types.
    ExternalUnindexedAncestor {
        name: String,
        declared_by: CodeUnit,
        may_name_indexed: bool,
    },
    /// Source could not establish the supertype clauses of `declared_by`, so
    /// the definite edges may omit any ancestor.
    SupertypesUnread { declared_by: CodeUnit },
}

impl HierarchyOpenReason {
    /// Stable reason label with the boundary name retained as data.
    pub fn description(&self) -> String {
        match self {
            Self::UnreadAncestor(ancestor) => format!("{}: {}", self.as_str(), ancestor.name),
            Self::OpenAncestorCandidates(candidates) => {
                let names: Vec<String> = candidates.iter().map(CodeUnit::fq_name).collect();
                format!("{}: {}", self.as_str(), names.join(", "))
            }
            Self::ExternalUnindexedAncestor { name, .. } => format!("{}: {name}", self.as_str()),
            _ => self.as_str().to_string(),
        }
    }

    /// Whether the work behind this reason stopped short, as opposed to
    /// finishing with a closed-world gap. An index builder keeps its positive
    /// edges and treats the declaration as an unbounded open candidate; the
    /// caller retains the stop receipt and decides whether to memoize it.
    pub fn stopped_short(&self) -> bool {
        matches!(
            self,
            Self::DescendantIndexUnavailable
                | Self::MemberFamily(
                    crate::analyzer::structural::resolution::MemberFamilyReason::HierarchyTruncated
                        | crate::analyzer::structural::resolution::MemberFamilyReason::ProviderUnavailable
                )
        )
    }

    /// Stable public reason label, shared by hierarchy presentation surfaces.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MemberFamily(reason) => reason.label(),
            Self::DescendantIndexUnavailable => "descendant_index_unavailable",
            Self::ForwardSatisfactionIncomplete => "forward_satisfaction_incomplete",
            Self::UnreadAncestor(_) => "unread_ancestor",
            Self::OpenAncestorCandidates(_) => "open_ancestor_candidates",
            Self::ExternalUnindexedAncestor { .. } => {
                crate::analyzer::structural::resolution::MemberFamilyReason::AncestorExternalUnindexed
                    .label()
            }
            Self::SupertypesUnread { .. } => "supertypes_unread",
        }
    }

    /// The declaration whose supertype clauses left the answer open, when the
    /// reason names one.
    pub fn declared_by(&self) -> Option<&CodeUnit> {
        match self {
            Self::ExternalUnindexedAncestor { declared_by, .. }
            | Self::SupertypesUnread { declared_by } => Some(declared_by),
            _ => None,
        }
    }

    /// Whether the definite edges still name every indexed ancestor, so the
    /// inverse (descendant) relation over indexed types built from them is
    /// exact. Only a clause proven to name a type outside the index
    /// qualifies.
    pub fn keeps_indexed_edges_exact(&self) -> bool {
        matches!(
            self,
            Self::ExternalUnindexedAncestor {
                may_name_indexed: false,
                ..
            }
        )
    }
}

/// A hierarchy answer owned by one request. Never retain it in a memo or cache.
///
/// Only `edges` are definite. Each ambiguous group contains alternatives for
/// one unresolved edge; none of those alternatives is a definite ancestor or
/// descendant. Ambiguity and open reasons both prevent an exhaustive answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HierarchyAnswer<T = CodeUnit> {
    pub edges: Vec<T>,
    pub ambiguous: Vec<Vec<T>>,
    pub open: Vec<HierarchyOpenReason>,
}

impl<T> HierarchyAnswer<T> {
    /// Construct a complete answer, preserving the provider's edge order.
    pub fn complete(edges: Vec<T>) -> Self {
        Self {
            edges,
            ambiguous: Vec::new(),
            open: Vec::new(),
        }
    }

    /// Unavailable facts must name their gap explicitly.
    pub fn incomplete(reason: HierarchyOpenReason) -> Self {
        Self {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: vec![reason],
        }
    }

    /// Union definite edges in CodeUnit order while retaining all uncertainty.
    pub fn merge(&mut self, other: Self)
    where
        T: Ord,
    {
        self.edges.extend(other.edges);
        self.edges.sort();
        self.edges.dedup();
        self.ambiguous.extend(other.ambiguous);
        self.open.extend(other.open);
    }

    pub fn is_complete(&self) -> bool {
        self.ambiguous.is_empty() && self.open.is_empty()
    }

    /// Whether the query stopped short (see [`HierarchyOpenReason::stopped_short`]).
    pub fn stopped_short(&self) -> bool {
        self.open.iter().any(HierarchyOpenReason::stopped_short)
    }

    /// Whether the definite edges name every indexed ancestor, so an inverse
    /// (descendant) relation over indexed types built from them is exact. An
    /// answer whose only open reasons name types outside the index qualifies.
    pub fn keeps_indexed_edges_exact(&self) -> bool {
        self.ambiguous.is_empty()
            && self
                .open
                .iter()
                .all(HierarchyOpenReason::keeps_indexed_edges_exact)
    }

    /// Lossy: drops ambiguous groups and open reasons. Only for callers whose
    /// language answers are complete by construction.
    pub fn definite(&self) -> &[T] {
        &self.edges
    }
}

/// One caller-owned hierarchy session, borrowed by every step of a walk.
/// The handle has one borrower and is never shared between Rayon tasks.
pub trait HierarchyQuery {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer;
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer;
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors;

    fn direct_ancestors_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        query_within_scope(scope, || self.direct_ancestors(unit))
    }

    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        query_within_scope(scope, || self.direct_descendants(unit))
    }
}

/// Compatibility adapter for providers whose direct reads need no session.
/// Each method forwards to the original provider, including scoped overrides.
pub struct ForwardingHierarchyQuery<'a, P: ?Sized>(pub &'a P);

impl<P: TypeHierarchyProvider + ?Sized> HierarchyQuery for ForwardingHierarchyQuery<'_, P> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.0.get_direct_ancestors(unit)
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.0.get_direct_descendants(unit)
    }
    fn member_family_ancestors(&mut self, unit: &CodeUnit) -> MemberFamilyAncestors {
        self.0.member_family_ancestors(unit)
    }
    fn direct_ancestors_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.0.get_direct_ancestors_within(unit, scope)
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        self.0.get_direct_descendants_within(unit, scope)
    }
}

pub trait TypeHierarchyProvider: Send + Sync {
    /// Invoke the walk once with a request-local hierarchy handle.
    fn with_hierarchy_query(&self, run: &mut dyn FnMut(&mut dyn HierarchyQuery)) {
        run(&mut ForwardingHierarchyQuery(self));
    }

    /// Root-aware entry lets workspace dispatch exclude unrelated delegates.
    /// Providers without workspace routing use their ordinary query boundary.
    fn with_hierarchy_query_for(
        &self,
        _root: &CodeUnit,
        run: &mut dyn FnMut(&mut dyn HierarchyQuery),
    ) {
        self.with_hierarchy_query(run);
    }

    fn get_direct_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer;
    fn get_direct_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer;

    /// The nominal member walk also needs the ancestors not represented by
    /// workspace declarations. Languages opt in without changing type lookup.
    /// The default names each clause the provider reported as outside the
    /// index as an unread ancestor without an inventory, so a family that
    /// reaches it stays open under that ancestor's name (#7363).
    fn member_family_ancestors(&self, owner: &CodeUnit) -> MemberFamilyAncestors {
        let answer = self.get_direct_ancestors(owner);
        MemberFamilyAncestors {
            resolved: answer.edges,
            ambiguous: answer.ambiguous,
            unread: answer
                .open
                .into_iter()
                .filter_map(|reason| match reason {
                    HierarchyOpenReason::ExternalUnindexedAncestor { name, .. } => {
                        Some(UnreadMemberFamilyAncestor {
                            name,
                            inventory: None,
                        })
                    }
                    _ => None,
                })
                .collect(),
        }
    }

    /// Whether an unread ancestor's complete method inventory can declare
    /// `member`. A method of another name never can. Parameter evidence from
    /// the language narrows further; without it the side stays open.
    fn member_family_inventory_matches(
        &self,
        member: &CodeUnit,
        inventory: &[PlatformInventoryMethod],
    ) -> bool {
        let methods: Vec<_> = inventory
            .iter()
            .filter(|method| method.name == member.identifier())
            .collect();
        if methods.is_empty() {
            return false;
        }
        let Some(arity) = self.member_family_parameter_arity(member) else {
            return true;
        };
        let methods: Vec<_> = methods
            .into_iter()
            .filter(|method| method.parameters.len() == arity)
            .collect();
        if methods.is_empty() {
            return false;
        }
        if methods.iter().any(|method| method.parameters.is_empty()) {
            return true;
        }
        let Some(parameters) = self.member_family_erased_parameters(member) else {
            return true;
        };
        methods.iter().any(|method| {
            parameters
                .iter()
                .map(String::as_str)
                .eq(method.parameters.iter().copied())
        })
    }

    /// The member's declared parameter count, when the language knows it.
    fn member_family_parameter_arity(&self, _member: &CodeUnit) -> Option<usize> {
        None
    }

    /// The member's parameter types resolved and erased the way the platform
    /// inventory spells them, when the language can resolve them.
    fn member_family_erased_parameters(&self, _member: &CodeUnit) -> Option<Vec<String>> {
        None
    }

    /// The member's declared parameter types for override matching, or `None`
    /// when the language does not read them structurally. The shared walk then
    /// falls back to the recorded parameter spellings, which can confirm an
    /// override but never refute one.
    fn member_family_parameter_types(
        &self,
        _member: &CodeUnit,
    ) -> Option<Vec<MemberFamilyParameterType>> {
        None
    }

    /// The type arguments `subtype` passes to its direct supertype `supertype`.
    fn member_family_supertype_arguments(
        &self,
        _subtype: &CodeUnit,
        _supertype: &CodeUnit,
    ) -> MemberFamilySupertypeArguments {
        MemberFamilySupertypeArguments::Unknown
    }

    fn supports_type_hierarchy(&self, code_unit: &CodeUnit) -> bool {
        code_unit.is_class()
    }

    fn get_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let mut result = None;
        self.with_hierarchy_query_for(code_unit, &mut |query| {
            result = Some(traverse_hierarchy(code_unit, query, |query, next| {
                query.direct_ancestors(next)
            }));
        });
        result.expect("hierarchy query callback runs once")
    }

    fn get_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let mut result = None;
        self.with_hierarchy_query_for(code_unit, &mut |query| {
            result = Some(traverse_hierarchy(code_unit, query, |query, next| {
                query.direct_descendants(next)
            }));
        });
        let mut answer = result.expect("hierarchy query callback runs once");
        answer.edges.sort();
        answer
    }

    /// [`Self::get_direct_ancestors`] under a caller's deadline.
    ///
    /// `Err(Cancelled)` means the resolution stopped short; it is never an empty answer,
    /// which stays the honest way to say "no resolvable base types". The
    /// default checks the deadline once and delegates, which is right for a
    /// provider whose ancestor resolution is a lookup. C++ overrides it because
    /// resolving one class's bases means walking that file's whole transitive
    /// `#include` closure.
    fn get_direct_ancestors_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        query_within_scope(scope, || self.get_direct_ancestors(code_unit))
    }

    /// [`Self::get_direct_descendants`] under a caller's deadline and workspace
    /// slice.
    ///
    /// `Incomplete` means required evidence was unavailable. `Cancelled` means
    /// the scope stopped. Neither is a complete empty answer; a failed build publishes
    /// nothing: a truncated index memoized as complete would be served to every
    /// later caller as the truth (the rule
    /// `cancelled_cold_candidate_discovery_does_not_publish_partial_index`
    /// pins for the Rust walk caches).
    ///
    /// The default checks the deadline once and delegates, which is the correct
    /// behaviour for a provider whose descendant answer is bounded by
    /// construction. Every provider that inverts the ancestor relation over the
    /// whole workspace overrides this; a provider that also honours
    /// [`DescendantIndexScope::admits`] builds one index per
    /// [`DescendantIndexVariant`]. Ignoring `admits` is sound -- the index is
    /// then a superset and the caller's own file filter still applies -- so
    /// only the providers where the prune pays for itself implement it.
    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        query_within_scope(scope, || self.get_direct_descendants(code_unit))
    }

    /// [`Self::get_descendants`] under a caller's deadline and workspace slice,
    /// polling once per node of the walk. Failures carry the same meaning as in
    /// [`Self::get_direct_descendants_within`].
    fn get_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, Cancelled> {
        let mut result = None;
        self.with_hierarchy_query_for(code_unit, &mut |query| {
            result = Some(traverse_hierarchy_while(
                code_unit,
                query,
                scope.cancellation(),
                |query, next| query.direct_descendants_within(next, scope),
            ));
        });
        let mut answer = result.expect("hierarchy query callback runs once")?;
        answer.edges.sort();
        Ok(answer)
    }

    fn get_polymorphic_matches<T: CodeUnitIndex>(
        &self,
        target: &CodeUnit,
        analyzer: &T,
    ) -> HierarchyAnswer
    where
        Self: Sized,
    {
        if !target.is_function() {
            return HierarchyAnswer::complete(Vec::new());
        }

        let Some(parent) = analyzer.parent_of(target) else {
            return HierarchyAnswer::complete(Vec::new());
        };

        self.get_descendants(&parent)
    }
}

/// Exact declaration identities plus compact ancestor-to-descendant rows.
///
/// `open_candidates` are the declarations whose own ancestor answer was
/// open (an unresolved or ambiguous base, or a stopped proof). Their definite
/// ancestors are rows like any other; the rest of their ancestry is unknown, so
/// any of them may also descend from any other type. A row is complete only
/// when no other declaration is an open candidate.
pub struct DirectDescendantIndex {
    nodes: Box<[CodeUnit]>,
    row_by_ancestor: HashMap<CodeUnit, u32>,
    descendants: CompactRows<u32>,
    /// Any language that produces open candidates must include them in its
    /// descendants authority digest (for Python, `descendants_authority_digest`
    /// in python/mod.rs); otherwise two indexes that differ only in their open
    /// set would certify the same descendant answers.
    open_candidates: Box<[CodeUnit]>,
    /// Ambiguous edges whose possible ancestor identities are known. A
    /// covering authority digest must include these edges as well as global
    /// open candidates.
    scoped_open_candidates: HashMap<CodeUnit, Vec<CodeUnit>>,
}

impl DirectDescendantIndex {
    pub fn estimated_retained_bytes(&self) -> usize {
        let node_bytes = self
            .nodes
            .iter()
            .map(|unit| {
                std::mem::size_of::<CodeUnit>()
                    + unit.fq_name().len()
                    + unit.signature().map_or(0, str::len)
                    + unit.source().rel_path().as_os_str().len()
                    + unit.source().root().as_os_str().len()
            })
            .sum::<usize>();
        std::mem::size_of::<Self>()
            + node_bytes * 2
            + self.row_by_ancestor.capacity()
                * (std::mem::size_of::<CodeUnit>() + std::mem::size_of::<u32>() + 1)
            + self.descendants.estimated_bytes() as usize
            + self
                .open_candidates
                .iter()
                .map(|unit| std::mem::size_of::<CodeUnit>() + unit.fq_name().len())
                .sum::<usize>()
            + self.scoped_open_candidates.capacity()
                * (std::mem::size_of::<CodeUnit>() + std::mem::size_of::<Vec<CodeUnit>>() + 1)
            + self
                .scoped_open_candidates
                .iter()
                .map(|(ancestor, candidates)| {
                    ancestor.fq_name().len()
                        + candidates.capacity() * std::mem::size_of::<CodeUnit>()
                        + candidates
                            .iter()
                            .map(|candidate| candidate.fq_name().len())
                            .sum::<usize>()
                })
                .sum::<usize>()
    }

    pub fn from_indexed_nodes(
        nodes: Vec<CodeUnit>,
        index_by_node: HashMap<CodeUnit, u32>,
        mut edges: Vec<(u32, u32)>,
    ) -> Self {
        normalize_indexed_edges(&nodes, &index_by_node, &mut edges);

        let row_count = usize::from(!edges.is_empty())
            + edges
                .windows(2)
                .filter(|pair| pair[0].0 != pair[1].0)
                .count();
        let mut row_by_ancestor = HashMap::default();
        let mut descendants = CompactRowsBuilder::with_capacity(row_count, edges.len());
        let mut cursor = 0;
        while cursor < edges.len() {
            let ancestor = edges[cursor].0;
            let start = cursor;
            while cursor < edges.len() && edges[cursor].0 == ancestor {
                cursor += 1;
            }
            let row =
                u32::try_from(descendants.rows()).expect("hierarchy index rows must fit in a u32");
            row_by_ancestor.insert(nodes[ancestor as usize].clone(), row);
            descendants.push_row(
                edges[start..cursor]
                    .iter()
                    .map(|(_, descendant)| *descendant),
            );
        }
        Self {
            nodes: nodes.into_boxed_slice(),
            row_by_ancestor,
            descendants: descendants.finish(),
            open_candidates: Box::default(),
            scoped_open_candidates: HashMap::default(),
        }
    }

    /// Record open descendant candidates only under their possible direct ancestors.
    pub fn with_scoped_open_candidates(mut self, edges: Vec<(CodeUnit, CodeUnit)>) -> Self {
        for (ancestor, candidate) in edges {
            self.scoped_open_candidates
                .entry(ancestor)
                .or_default()
                .push(candidate);
        }
        for candidates in self.scoped_open_candidates.values_mut() {
            candidates.sort();
            candidates.dedup();
        }
        self
    }

    /// Whether any global or ancestor-scoped candidate is open.
    pub fn has_open_candidates(&self) -> bool {
        !self.open_candidates.is_empty() || !self.scoped_open_candidates.is_empty()
    }

    /// Record the candidates whose ancestor answer is open, in `CodeUnit` order.
    pub fn with_open_candidates(mut self, mut open_candidates: Vec<CodeUnit>) -> Self {
        open_candidates.sort();
        open_candidates.dedup();
        self.open_candidates = open_candidates.into_boxed_slice();
        self
    }

    /// The candidates whose ancestor answer is open, in `CodeUnit` order.
    /// Every class the index was built over.
    pub fn nodes(&self) -> &[CodeUnit] {
        &self.nodes
    }

    pub fn open_candidates(&self) -> &[CodeUnit] {
        &self.open_candidates
    }

    /// The definite descendants of `ancestor`, sorted, with the index's open
    /// candidates as typed incompleteness, excluding the ancestor itself.
    pub fn answer(&self, ancestor: &CodeUnit) -> HierarchyAnswer {
        let mut edges: Vec<_> = self.descendants(ancestor).into_iter().collect();
        edges.sort();
        let mut answer = HierarchyAnswer::complete(edges);
        let scoped = self.scoped_open_candidates.get(ancestor);
        let mut open_candidates: Vec<_> = self
            .open_candidates
            .iter()
            .chain(scoped.into_iter().flatten())
            .filter(|candidate| *candidate != ancestor)
            .cloned()
            .collect();
        // Each source is already sorted and deduplicated. Only their union
        // needs another sort, so global-only providers keep their read cost.
        if !self.open_candidates.is_empty() && scoped.is_some_and(|items| !items.is_empty()) {
            open_candidates.sort();
            open_candidates.dedup();
        }
        if !open_candidates.is_empty() {
            answer
                .open
                .push(HierarchyOpenReason::OpenAncestorCandidates(open_candidates));
        }
        answer
    }

    pub fn descendants(&self, ancestor: &CodeUnit) -> HashSet<CodeUnit> {
        let Some(row) = self.row_by_ancestor.get(ancestor).copied() else {
            return HashSet::default();
        };
        self.descendants
            .row(row as usize)
            .iter()
            .map(|descendant| self.nodes[*descendant as usize].clone())
            .collect()
    }
}

/// Invert the ancestor relation over every class the analyzer indexes.
///
/// `scope` decides two things. Its predicate drops declarations before they are
/// ever handed to `get_direct_ancestors`, which is where the per-declaration
/// resolution cost is charged (for C++ that is a whole transitive `#include`
/// closure per declaring file). Its token bounds the loop: `None` means the
/// build stopped short (including an unavailable source exclusion) and must not
/// be published.
pub fn build_direct_descendant_index<A, P>(
    analyzer: &A,
    provider: &P,
    scope: &DescendantIndexScope<'_>,
) -> Option<DirectDescendantIndex>
where
    A: CodeUnitIndex,
    P: TypeHierarchyProvider + ?Sized,
{
    let mut result = None;
    provider.with_hierarchy_query(&mut |query| {
        result = Some(build_direct_descendant_index_in_query(
            analyzer, query, scope,
        ));
    });
    result.expect("hierarchy query callback runs once")
}

/// Invert ancestors inside an already-open query without opening another one.
pub fn build_direct_descendant_index_in_query<A: CodeUnitIndex>(
    analyzer: &A,
    query: &mut dyn HierarchyQuery,
    scope: &DescendantIndexScope<'_>,
) -> Option<DirectDescendantIndex> {
    let mut candidates = Vec::new();
    for candidate in analyzer.all_declarations().filter(CodeUnit::is_class) {
        if match scope.admits(&candidate) {
            Ok(value) => value,
            Err(reason) => {
                let _unavailable = reason;
                return None;
            }
        } {
            candidates.push(candidate);
        }
    }
    build_direct_descendant_index_from_candidates(
        candidates,
        |candidate| query.direct_ancestors_within(candidate, scope).ok(),
        &scope.keep_going(),
    )
}

/// The edge-building half of [`build_direct_descendant_index`], for providers
/// that assemble their candidate list some other way.
///
/// `keep_going` is polled once per candidate. That granularity is the natural
/// checkpoint: one candidate is one `direct_ancestors` call, which is the unit
/// of work whose tens of thousands of repetitions made this loop unbounded in
/// the first place (issue #1748). `direct_ancestors` answers `None` when its
/// own work stopped short. A stopped answer contributes its proven edges and
/// remains an unbounded open candidate. Its caller retains the stop receipt
/// and decides whether the index can be memoized. An open answer contributes
/// its definite edges and makes the candidate an open candidate of the index,
/// unless its only open reasons name types outside the index
/// ([`HierarchyAnswer::keeps_indexed_edges_exact`]).
pub fn build_direct_descendant_index_from_candidates<F>(
    mut candidates: Vec<CodeUnit>,
    mut direct_ancestors: F,
    keep_going: &dyn Fn() -> bool,
) -> Option<DirectDescendantIndex>
where
    F: FnMut(&CodeUnit) -> Option<HierarchyAnswer>,
{
    candidates.sort();
    candidates.dedup();
    let mut types_by_fq_name: HashMap<String, Vec<CodeUnit>> = HashMap::default();
    for candidate in &candidates {
        types_by_fq_name
            .entry(candidate.fq_name())
            .or_default()
            .push(candidate.clone());
    }
    let mut nodes = candidates.clone();
    let mut index_by_node: HashMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            (
                node.clone(),
                u32::try_from(index).expect("hierarchy index declarations must fit in a u32"),
            )
        })
        .collect();
    let mut edges = Vec::new();
    let mut open_candidates = Vec::new();
    for candidate in candidates {
        if !keep_going() {
            return None;
        }
        let descendant = index_by_node[&candidate];
        let answer = direct_ancestors(&candidate)?;
        // A clause naming a type outside the index leaves every indexed edge
        // known: no indexed type can descend through it, so it does not make
        // the candidate open (#7363).
        if !answer.keeps_indexed_edges_exact() {
            open_candidates.push(candidate.clone());
        }
        for ancestor in answer.edges {
            let ancestor = types_by_fq_name
                .get(&ancestor.fq_name())
                .and_then(|same_name| {
                    let mut same_source = same_name
                        .iter()
                        .filter(|unit| unit.source() == candidate.source());
                    let exact = same_source.next()?;
                    same_source.next().is_none().then(|| exact.clone())
                })
                .unwrap_or(ancestor);
            let ancestor = *index_by_node.entry(ancestor.clone()).or_insert_with(|| {
                let index = u32::try_from(nodes.len())
                    .expect("hierarchy index declarations must fit in a u32");
                nodes.push(ancestor);
                index
            });
            edges.push((ancestor, descendant));
        }
    }
    Some(
        DirectDescendantIndex::from_indexed_nodes(nodes, index_by_node, edges)
            .with_open_candidates(open_candidates),
    )
}

fn traverse_hierarchy(
    root: &CodeUnit,
    query: &mut dyn HierarchyQuery,
    mut next: impl FnMut(&mut dyn HierarchyQuery, &CodeUnit) -> HierarchyAnswer,
) -> HierarchyAnswer {
    traverse_hierarchy_edges(root, |unit| next(query, unit))
}

fn traverse_hierarchy_while(
    root: &CodeUnit,
    query: &mut dyn HierarchyQuery,
    cancellation: &CancellationToken,
    mut next: impl FnMut(&mut dyn HierarchyQuery, &CodeUnit) -> Result<HierarchyAnswer, Cancelled>,
) -> Result<HierarchyAnswer, Cancelled> {
    traverse_hierarchy_edges_while(root, cancellation, |unit| next(query, unit))
}

/// [`traverse_hierarchy`] under a deadline: polls once per node popped and
/// propagates a stopped step as `Err(Cancelled)` rather than returning the nodes it had
/// already collected. A partial subtype set read as complete would let a caller
/// conclude that a class has no further subclasses.
fn traverse_hierarchy_edges_while<F>(
    root: &CodeUnit,
    cancellation: &CancellationToken,
    mut next: F,
) -> Result<HierarchyAnswer, Cancelled>
where
    F: FnMut(&CodeUnit) -> Result<HierarchyAnswer, Cancelled>,
{
    let mut result = HierarchyAnswer::complete(Vec::new());
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::from([root.clone()]);
    while let Some(current) = queue.pop_front() {
        let answer = next(&current)?;
        result.ambiguous.extend(answer.ambiguous);
        for reason in answer.open {
            // One index's open candidates are the same at every node of the
            // walk; name each distinct set once.
            if let HierarchyOpenReason::OpenAncestorCandidates(candidates) = &reason
                && result.open.iter().any(|seen| {
                    matches!(seen, HierarchyOpenReason::OpenAncestorCandidates(other) if other == candidates)
                })
            {
                continue;
            }
            result.open.push(reason);
        }
        for item in answer.edges {
            if seen.insert(item.fq_name()) {
                queue.push_back(item.clone());
                result.edges.push(item);
            }
        }
        if !queue.is_empty() && cancellation.is_cancelled() {
            return Err(Cancelled);
        }
    }
    Ok(result)
}

fn traverse_hierarchy_edges<F>(root: &CodeUnit, mut next: F) -> HierarchyAnswer
where
    F: FnMut(&CodeUnit) -> HierarchyAnswer,
{
    // Both variants share the traversal and completeness accounting. An owned
    // live token makes stopping impossible for this unscoped request.
    traverse_hierarchy_edges_while(root, &CancellationToken::new(), |unit| Ok(next(unit)))
        .expect("unscoped hierarchy traversal cannot stop")
}

#[cfg(test)]
mod hierarchy_traversal_properties {
    use super::*;
    use crate::analyzer::model::CodeUnitType;
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    const NODES: usize = 8;

    fn node(index: usize) -> CodeUnit {
        CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "Hierarchy.java"),
            CodeUnitType::Class,
            "",
            format!("N{index}"),
        )
    }

    #[test]
    fn transitive_walks_borrow_one_query_and_preserve_scoped_dispatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Provider(AtomicUsize);
        struct Query;
        impl HierarchyQuery for Query {
            fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
                let index = index_of(unit);
                HierarchyAnswer::complete(if index < 2 {
                    vec![node(index + 1)]
                } else {
                    Vec::new()
                })
            }
            fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
                self.direct_ancestors(unit)
            }
            fn member_family_ancestors(&mut self, _unit: &CodeUnit) -> MemberFamilyAncestors {
                MemberFamilyAncestors::default()
            }
            fn direct_descendants_within(
                &mut self,
                _unit: &CodeUnit,
                _scope: &DescendantIndexScope<'_>,
            ) -> Result<HierarchyAnswer, Cancelled> {
                Err(Cancelled)
            }
        }
        impl TypeHierarchyProvider for Provider {
            fn get_direct_ancestors(&self, _unit: &CodeUnit) -> HierarchyAnswer {
                panic!("the walk must use its query")
            }
            fn get_direct_descendants(&self, _unit: &CodeUnit) -> HierarchyAnswer {
                panic!("the walk must use its query")
            }
            fn with_hierarchy_query(&self, run: &mut dyn FnMut(&mut dyn HierarchyQuery)) {
                self.0.fetch_add(1, Ordering::Relaxed);
                run(&mut Query);
            }
        }
        let provider = Provider(AtomicUsize::new(0));
        assert_eq!(
            provider.get_ancestors(&node(0)).edges,
            vec![node(1), node(2)]
        );
        assert_eq!(provider.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            provider.get_descendants(&node(0)).edges,
            vec![node(1), node(2)]
        );
        assert_eq!(provider.0.load(Ordering::Relaxed), 2);
        let cancellation = CancellationToken::new();
        assert!(
            provider
                .get_descendants_within(
                    &node(0),
                    &DescendantIndexScope::whole_workspace(&cancellation)
                )
                .is_err()
        );
        assert_eq!(provider.0.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn default_query_forwards_scoped_provider_overrides() {
        struct Provider;
        impl TypeHierarchyProvider for Provider {
            fn get_direct_ancestors(&self, _unit: &CodeUnit) -> HierarchyAnswer {
                HierarchyAnswer::complete(vec![node(1)])
            }
            fn get_direct_descendants(&self, _unit: &CodeUnit) -> HierarchyAnswer {
                HierarchyAnswer::complete(vec![node(2)])
            }
            fn get_direct_ancestors_within(
                &self,
                _unit: &CodeUnit,
                _scope: &DescendantIndexScope<'_>,
            ) -> Result<HierarchyAnswer, Cancelled> {
                Err(Cancelled)
            }
            fn member_family_ancestors(&self, _unit: &CodeUnit) -> MemberFamilyAncestors {
                MemberFamilyAncestors {
                    resolved: vec![node(3)],
                    ..Default::default()
                }
            }
        }
        let cancellation = CancellationToken::new();
        Provider.with_hierarchy_query(&mut |query| {
            assert_eq!(query.direct_ancestors(&node(0)).edges, vec![node(1)]);
            assert_eq!(query.direct_descendants(&node(0)).edges, vec![node(2)]);
            assert_eq!(
                query.member_family_ancestors(&node(0)).resolved,
                vec![node(3)]
            );
            assert!(
                query
                    .direct_ancestors_within(
                        &node(0),
                        &DescendantIndexScope::whole_workspace(&cancellation)
                    )
                    .is_err()
            );
        });
    }

    fn index_of(unit: &CodeUnit) -> usize {
        unit.fq_name()[1..].parse().expect("test node name")
    }

    #[test]
    fn closure_preserves_uncertainty_without_traversing_alternatives() {
        let mut visited = Vec::new();
        let answer = traverse_hierarchy_edges(&node(0), |unit| {
            let id = index_of(unit);
            visited.push(id);
            match id {
                0 => HierarchyAnswer {
                    edges: vec![node(1), node(1)],
                    ambiguous: vec![vec![node(2), node(3)]],
                    open: Vec::new(),
                },
                1 => HierarchyAnswer {
                    edges: Vec::new(),
                    ambiguous: vec![vec![node(4), node(5)]],
                    open: vec![HierarchyOpenReason::UnreadAncestor(
                        UnreadMemberFamilyAncestor {
                            name: "External".into(),
                            inventory: None,
                        },
                    )],
                },
                _ => panic!("ambiguous alternatives must not be traversed"),
            }
        });
        assert_eq!(visited, vec![0, 1]);
        assert_eq!(answer.edges, vec![node(1)]);
        assert_eq!(
            answer.ambiguous,
            vec![vec![node(2), node(3)], vec![node(4), node(5)]]
        );
        assert!(
            matches!(answer.open.as_slice(), [HierarchyOpenReason::UnreadAncestor(ancestor)] if ancestor.name == "External")
        );
        assert!(!answer.is_complete());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12211: an open candidate tainted its own descendant answer"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12172: an open candidate's own ancestry tainted its descendant query"
    )]
    fn an_open_candidate_does_not_taint_its_own_descendants() {
        let project = ProjectFile::new(std::env::temp_dir(), "Hierarchy.java");
        let class = |name: &str| CodeUnit::new(project.clone(), CodeUnitType::Class, "", name);
        let base = class("Base");
        let open = class("Open");
        let derived = class("Derived");
        let index = build_direct_descendant_index_from_candidates(
            vec![base.clone(), open.clone(), derived.clone()],
            |candidate| {
                if candidate == &open {
                    Some(HierarchyAnswer {
                        edges: vec![base.clone()],
                        open: vec![HierarchyOpenReason::UnreadAncestor(
                            UnreadMemberFamilyAncestor {
                                name: "Mystery".into(),
                                inventory: None,
                            },
                        )],
                        ambiguous: Vec::new(),
                    })
                } else if candidate == &derived {
                    Some(HierarchyAnswer::complete(vec![open.clone()]))
                } else {
                    Some(HierarchyAnswer::complete(Vec::new()))
                }
            },
            &|| true,
        )
        .expect("finished open answers build an index");

        let base_answer = index.answer(&base);
        assert!(!base_answer.is_complete());
        assert!(matches!(
            base_answer.open.as_slice(),
            [HierarchyOpenReason::OpenAncestorCandidates(candidates)]
                if candidates == std::slice::from_ref(&open)
        ));

        let own = index.answer(&open);
        assert!(own.is_complete(), "{own:?}");
        assert_eq!(own.edges, vec![derived]);
    }

    /// Edge lists may repeat a target, hold self loops and form cycles.
    fn graphs() -> impl Strategy<Value = Vec<Vec<usize>>> {
        proptest::collection::vec(proptest::collection::vec(0..NODES, 0..5), NODES)
    }

    /// Reference by relaxation: `distance[n]` is the fewest edges on a path
    /// from `root` to `n` that uses at least one edge. This makes the root
    /// reachable only through a cycle, which is what the traversal reports.
    fn reference_distances(graph: &[Vec<usize>], root: usize) -> BTreeMap<usize, usize> {
        let mut distance: BTreeMap<usize, usize> = BTreeMap::new();
        for &next in &graph[root] {
            distance.insert(next, 1);
        }
        loop {
            let mut changed = false;
            for (from, edges) in graph.iter().enumerate() {
                let Some(&base) = distance.get(&from) else {
                    continue;
                };
                for &to in edges {
                    if distance.get(&to).is_none_or(|&known| known > base + 1) {
                        distance.insert(to, base + 1);
                        changed = true;
                    }
                }
            }
            if !changed {
                return distance;
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// On any graph, cyclic or not, the traversal terminates, returns each
        /// reachable declaration exactly once in breadth-first order, and asks
        /// for each declaration's neighbours once (the root twice when a cycle
        /// returns to it).
        #[test]
        fn visits_exactly_the_reachable_set_once_in_breadth_first_order(
            graph in graphs(),
            root in 0..NODES,
        ) {
            let mut calls: BTreeMap<usize, usize> = BTreeMap::new();
            let result = traverse_hierarchy_edges(&node(root), |unit| {
                let id = index_of(unit);
                *calls.entry(id).or_default() += 1;
                HierarchyAnswer::complete(graph[id].iter().map(|&to| node(to)).collect())
            });
            let found: Vec<usize> = result.edges.iter().map(index_of).collect();

            let distance = reference_distances(&graph, root);
            let unique: BTreeSet<usize> = found.iter().copied().collect();
            prop_assert_eq!(found.len(), unique.len(), "a declaration was returned twice: {:?}", found);
            prop_assert_eq!(unique, distance.keys().copied().collect::<BTreeSet<_>>());
            prop_assert!(
                found.windows(2).all(|pair| distance[&pair[0]] <= distance[&pair[1]]),
                "not breadth-first: {:?} with distances {:?}", found, distance
            );
            // The root is not in the seen set when the walk starts, so a cycle
            // back to it expands it a second time; every other node once.
            prop_assert!(
                calls.iter().all(|(&id, &count)| count == 1 || (id == root && count == 2)),
                "repeated expansion: {:?}", calls
            );

            // The deadline-aware variant agrees when never cancelled.
            let live = CancellationToken::new();
            let guarded = traverse_hierarchy_edges_while(&node(root), &live, |unit| {
                Ok(HierarchyAnswer::complete(graph[index_of(unit)].iter().map(|&to| node(to)).collect()))
            });
            let guarded = guarded.expect("live traversal");
            prop_assert!(guarded.is_complete());
            prop_assert_eq!(guarded.edges, result.edges);
        }

        /// A failed neighbour step is propagated, not hidden behind a partial
        /// answer; a cancelled token stops a traversal that has work left but
        /// does not disturb one whose root has no neighbours.
        #[test]
        fn guarded_traversal_never_returns_a_partial_answer(
            graph in graphs(),
            root in 0..NODES,
            fail_on in 0..NODES,
        ) {
            let reachable = reference_distances(&graph, root);
            let failing = traverse_hierarchy_edges_while(&node(root), &CancellationToken::new(), |unit| {
                let id = index_of(unit);
                if id == fail_on { Err(Cancelled) } else { Ok(HierarchyAnswer::complete(graph[id].iter().map(|&to| node(to)).collect())) }
            });
            // The failing node's neighbours are requested when it is the root or
            // is itself returned, so it is only skipped when neither holds.
            let requested = fail_on == root || reachable.contains_key(&fail_on);
            prop_assert_eq!(failing.is_err(), requested);

            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let stopped = traverse_hierarchy_edges_while(&node(root), &cancelled, |unit| {
                Ok(HierarchyAnswer::complete(graph[index_of(unit)].iter().map(|&to| node(to)).collect()))
            });
            prop_assert_eq!(stopped.is_err(), !graph[root].is_empty());
            if graph[root].is_empty() {
                let stopped = stopped.expect("empty traversal");
                prop_assert!(stopped.is_complete());
                prop_assert!(stopped.edges.is_empty());
            }
        }
    }
}
