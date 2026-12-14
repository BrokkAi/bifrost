//! Selected-source owner evidence with replaying read capture.
//!
//! `RustOwnerProof` is the route state native consumers use for owner roots,
//! crate-root membership, extern-prelude aliases and implicit prelude controls.
//! The legacy walker dereferences to it, so both observe the same completion,
//! failure and cancellation semantics. It owns no walk-only state: its caches,
//! route reads and persisted decoders are the native ones.

use std::cell::{Cell, RefCell};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering as AtomicOrdering;

use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::internal_memo_partitions;
use brokk_bifrost_core::analyzer::memo_attribution::ReplayingMemoEntry;
use brokk_bifrost_core::analyzer::project::SelectedSourceMembership;
use brokk_bifrost_core::analyzer::project_reads::ReadCapability;
use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use brokk_bifrost_core::path_utils::workspace_relative_slash_path;
use brokk_bifrost_core::retention_budget::RetainedBytes;

use crate::cargo_routes::{RustFileRoutes, RustUnscopedLibraries};
use crate::declaration_rows::RustUsageQueries;
use crate::graph_support::{
    RustCargoRouteError, RustFactSource, RustPackageFileIndex, RustRoutedAnswer,
    source_membership_with_completion,
};
use crate::route_cache::{
    LeafCompletion, ModuleDeclarations, ReplayingWalkCache, RustModuleBindingKey, RustWalkCaches,
    WalkCompletion, WalkFill, Walked, missing_route_failure_cause,
};
use crate::rust_paths::ModuleKey;

/// Monotone summary of typed completions observed by one `RustUsageWalks`.
///
/// Updated only from `LeafCompletion` and `Walked`'s immutable `WalkState`
/// (`SettledClosed` or `SettledOpen` is fixed at construction; provisional
/// cycle values have no completion and are never observed). Recording only
/// this status lets `BudgetRegion` evict and reclaim observed open fills
/// immediately instead of pinning their payloads for the walker's lifetime
/// (#14196).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ObservedCompletion {
    #[default]
    Closed,
    Open,
    Aborted,
}

impl ObservedCompletion {
    fn observe_open(self) -> Self {
        match self {
            Self::Closed => Self::Open,
            Self::Open | Self::Aborted => self,
        }
    }

    pub(crate) fn observe_aborted(self) -> Self {
        Self::Aborted
    }

    pub(crate) fn observe_walk<T>(self, walked: &Walked<T>) -> Self {
        if walked.completion().is_some_and(WalkCompletion::is_open) {
            self.observe_open()
        } else {
            self
        }
    }

    pub(crate) fn observe_leaf(
        self,
        completion: LeafCompletion,
    ) -> (Self, Vec<QueryReadIncomplete>) {
        match completion {
            LeafCompletion::Open(_) => (self.observe_open(), Vec::new()),
            LeafCompletion::Aborted(reasons) => (self.observe_aborted(), reasons),
            LeafCompletion::Closed => (self, Vec::new()),
        }
    }

    pub(crate) fn is_closed(self) -> bool {
        matches!(self, Self::Closed)
    }

    pub(crate) fn is_aborted(self) -> bool {
        matches!(self, Self::Aborted)
    }
}

/// Provisional dependencies are request-local cycle keys, never a retained
/// authority or a second memo. A completed group discharges its own keys.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) enum WalkDependency {
    Alias(ModuleKey),
    Binding(RustModuleBindingKey),
}

type DependencyStack = RefCell<Vec<HashSet<WalkDependency>>>;
struct DependencyCapture<'a>(Option<&'a DependencyStack>);
impl<'a> DependencyCapture<'a> {
    fn new(stack: &'a DependencyStack) -> Self {
        stack.borrow_mut().push(HashSet::default());
        Self(Some(stack))
    }
    fn finish(mut self) -> HashSet<WalkDependency> {
        self.0
            .take()
            .expect("active dependency scope")
            .borrow_mut()
            .pop()
            .expect("dependency scope")
    }
}
impl Drop for DependencyCapture<'_> {
    fn drop(&mut self) {
        if let Some(stack) = self.0.take() {
            stack.borrow_mut().pop().expect("dependency scope");
        }
    }
}

/// A view that answers the cross-file usage questions by walking, borrowing the
/// analyzer for its store handle, its Cargo routes, and its bounded caches.
///
/// Cheap to construct: everything expensive is behind a cache on the analyzer,
/// and the only per-walker state is the cycle bookkeeping the alias recursion
/// needs.
///
/// Owner evidence and its replaying request state, shared by native consumers
/// and the legacy walker.
pub struct RustOwnerProof<'a> {
    pub(crate) analyzer: &'a dyn RustFactSource,
    /// Proof that the request scope this walker serves is open. The walker is
    /// a per-query object whose lifetime is inside the scope's, so it carries
    /// the proof for the syntax reads its walks make (issue #2414 step 3).
    pub(crate) token: QueryToken<'a>,
    pub(crate) queries: RustUsageQueries<'a>,
    /// Monotone status of typed open/aborted route reads observed by this
    /// request. Closed reads leave the state unchanged, and observed open
    /// fills are not retained. This derives negative-proof coverage and abort
    /// suppression, not cache admission; each memo value carries its own
    /// completion.
    pub(crate) observed: Cell<ObservedCompletion>,
    /// Request-local suppression of failed file-route demands. Each later
    /// consumer replays the original failure into its own completion owner.
    /// These causes never enter the generation cache.
    pub(crate) failed_routes: RefCell<HashMap<ProjectFile, Vec<QueryReadIncomplete>>>,
    pub(crate) dependencies: DependencyStack,
    pub(crate) files: RustPackageFileIndex<'a>,
    pub caches: Arc<RustWalkCaches>,
    /// Replays a kept walk value's fill reads into this walker's consumer.
    pub(crate) reads: ReadCapability,
    /// The request's cooperative-cancellation predicate, when the caller
    /// supplied one. Every unbounded loop below polls it, and no cache is
    /// written after it trips: a scan whose budget expired must stop doing
    /// work, and the truncated answer it was holding must not be memoized for
    /// the rest of the generation.
    pub(crate) keep_going: Option<&'a dyn Fn() -> bool>,
}

impl<'a> RustOwnerProof<'a> {
    pub fn new(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
    ) -> Result<Self, RustCargoRouteError> {
        Ok(Self::with_progress(analyzer, token, None, false))
    }

    pub fn new_while(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: &'a dyn Fn() -> bool,
        certified: bool,
    ) -> Result<Self, RustCargoRouteError> {
        Ok(Self::with_progress(
            analyzer,
            token,
            Some(keep_going),
            certified,
        ))
    }
    pub(crate) fn with_progress(
        analyzer: &'a dyn RustFactSource,
        token: QueryToken<'a>,
        keep_going: Option<&'a dyn Fn() -> bool>,
        certified: bool,
    ) -> Self {
        let files = if certified {
            RustPackageFileIndex::certified(analyzer, token, keep_going)
        } else {
            RustPackageFileIndex::new(analyzer, token, keep_going)
        };
        Self {
            analyzer,
            token,
            queries: RustUsageQueries::new(analyzer),
            observed: Cell::new(ObservedCompletion::default()),
            failed_routes: RefCell::new(HashMap::default()),
            dependencies: RefCell::new(Vec::new()),
            files,
            caches: Arc::clone(analyzer.walk_caches()),
            reads: analyzer.read_capability(),
            keep_going,
        }
    }
    pub(crate) fn observe(&self, completion: LeafCompletion) -> Vec<QueryReadIncomplete> {
        let (next, reasons) = self.observed.get().observe_leaf(completion);
        self.observed.set(next);
        reasons
    }

    pub(crate) fn observe_walk<T>(&self, walked: &Walked<T>) {
        self.observed.set(self.observed.get().observe_walk(walked));
    }

    pub(crate) fn route_read_with_leaf_status<T>(
        &self,
        read: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<(T, bool), (RustCargoRouteError, Vec<QueryReadIncomplete>)> {
        let mut read = Some(read);
        let mut result = None;
        let completion = self.analyzer.capture_leaf_completion(&mut || {
            result = Some(read.take().expect("one route read")());
        });
        let result = result.expect("the completion capture ran its builder");
        let leaf_closed = matches!(completion, LeafCompletion::Closed);
        let mut reasons = self.observe(completion);
        match result {
            Ok(value) => Ok((value, leaf_closed)),
            Err(error) => {
                debug_assert!(
                    !reasons.is_empty(),
                    "a failed route read records its typed cause"
                );
                if reasons.is_empty() {
                    reasons.push(missing_route_failure_cause());
                    self.analyzer.replay_route_failure(&reasons);
                    self.observed.set(self.observed.get().observe_aborted());
                }
                Err((error, reasons))
            }
        }
    }

    pub(crate) fn route_read<T>(
        &self,
        read: impl FnOnce() -> Result<T, RustCargoRouteError>,
    ) -> Result<T, (RustCargoRouteError, Vec<QueryReadIncomplete>)> {
        self.route_read_with_leaf_status(read)
            .map(|(value, _)| value)
    }

    /// The request asked this walk to stop.
    ///
    /// Every loop that can visit an unbounded number of candidates polls this,
    /// and every cache write is gated on it. Fallible walks report `Cancelled`
    /// instead of publishing a truncated answer for the rest of the generation.
    pub fn cancelled(&self) -> bool {
        self.keep_going.is_some_and(|keep_going| !keep_going())
    }

    /// The routes of the units that hold `file`.
    ///
    /// Every successful question asks the analyzer. Its request memo answers a repeated
    /// question and replays the answer's reads into the consumer asking now,
    /// so a walk-cache fill that asks what another fill already asked still
    /// records the routes it depends on. A walker-local copy would give that
    /// second fill the answer without its reads, and a later request that hits
    /// the fill would not see the routes change.
    ///
    /// A route error leaves the answer empty and incomplete: the producer has
    /// recorded the structured failure on the query scope, which rejects the
    /// enclosing result, and a cancelled walk is stopped by its own polling.
    /// An unavailable question is not asked again. Its original typed causes
    /// are replayed into each later consumer, and the aborted observation
    /// keeps later values of this walker out of the shared caches.
    /// Cancellation is retried so each consumer observes its typed cause and
    /// a progress predicate that resumes can ask the producer again.
    pub fn file_routes(&self, file: &ProjectFile) -> RustFileRoutes {
        if let Some(reasons) = self.failed_routes.borrow().get(file) {
            self.analyzer.replay_route_failure(reasons);
            return RustFileRoutes::with_completeness(Vec::new(), false);
        }
        match self.route_read(|| self.analyzer.file_routes(file, self.keep_going)) {
            Ok(routes) => routes,
            Err((RustCargoRouteError::Unavailable, reasons)) => {
                self.failed_routes
                    .borrow_mut()
                    .insert(file.clone(), reasons);
                RustFileRoutes::with_completeness(Vec::new(), false)
            }
            Err((RustCargoRouteError::Cancelled, _)) => {
                RustFileRoutes::with_completeness(Vec::new(), false)
            }
        }
    }

    pub(crate) fn cached_walk<K, T, E>(
        &self,
        cache: impl FnOnce(&RustWalkCaches) -> &ReplayingWalkCache<K, T>,
        key: &K,
        compute: impl FnOnce() -> Result<WalkFill<K, T>, E>,
    ) -> Result<Walked<T>, E>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + 'static,
    {
        let result = cache(&self.caches).get_or_try_fill(
            &self.reads,
            key,
            &|completion| self.analyzer.walk_completion_is_current(completion),
            || {
                let capture = DependencyCapture::new(&self.dependencies);
                let mut compute = Some(compute);
                let mut result = None;
                let completion = self.analyzer.capture_walk_completion(&mut || {
                    result = Some(compute.take().expect("one walk build")());
                });
                let fill = result.expect("the completion capture ran its builder")?;
                let pending = capture.finish();
                let fill = match fill {
                    WalkFill::Group {
                        value, completions, ..
                    } if !pending.is_empty() => {
                        ReplayingMemoEntry::from_parts(
                            (),
                            internal_memo_partitions::recipe(completions.partitions()),
                        )
                        .replay(&self.reads.memo_attribution());
                        WalkFill::Provisional(value)
                    }
                    WalkFill::Settled(value) if !pending.is_empty() => WalkFill::Provisional(value),
                    other => other,
                };
                let completion = if self.observed.get().is_aborted() {
                    None
                } else {
                    completion
                };
                Ok((fill, completion))
            },
        )?;
        self.observe_walk(&result);
        Ok(result)
    }

    pub(crate) fn cached_walk_value<K, T>(
        &self,
        cache: impl FnOnce(&RustWalkCaches) -> &ReplayingWalkCache<K, T>,
        key: &K,
        compute: impl FnOnce() -> T,
    ) -> Walked<T>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + RetainedBytes + 'static,
        T: Send + Sync + 'static,
    {
        self.cached_walk(cache, key, || {
            Ok::<_, std::convert::Infallible>(WalkFill::settled(compute()))
        })
        .unwrap_or_else(|never| match never {})
    }

    /// Membership in the analyzed-file set, from the package listing of the
    /// units that name `file`. A positive answer keeps its meaning. A negative
    /// from an incomplete answer is unknown and reads as a member: the callers
    /// use this to drop candidates, and dropping one on missing evidence would
    /// close a scope. A route error reads the same way; the source has recorded
    /// it on the query scope (which rejects the enclosing result) unless the
    /// request was cancelled, which the walk's own polling reports.
    pub fn is_analyzed(&self, file: &ProjectFile) -> bool {
        self.analyzed_candidate(file).value
    }

    pub(crate) fn analyzed_candidate(&self, file: &ProjectFile) -> RustRoutedAnswer<bool> {
        match source_membership_with_completion(self.analyzer, file) {
            SelectedSourceMembership::Selected(_) => self
                .route_read(|| self.files.contains(file))
                .map(|answer| RustRoutedAnswer {
                    value: answer.value || !answer.complete,
                    complete: answer.complete,
                })
                .unwrap_or_else(|_| RustRoutedAnswer::incomplete(true)),
            SelectedSourceMembership::Absent => RustRoutedAnswer::complete(false),
            SelectedSourceMembership::Unavailable => {
                self.observed.set(self.observed.get().observe_open());
                RustRoutedAnswer::incomplete(false)
            }
        }
    }

    /// The files that back the module named `package`.
    ///
    /// Two sources, matching the two maps `RustModuleFiles` built: the files
    /// whose path-derived package IS this module, and the files that declare a
    /// module of this fq name. The second lookup goes through the store's
    /// short-name index rather than `definitions(fq_name)`, because
    /// `definitions` keeps one declaration per fq name and two files can
    /// legitimately declare the same module path (see Surprises).
    pub fn files_in_module_package(&self, package: &str) -> Walked<Vec<ProjectFile>> {
        self.cached_walk(
            |c| &c.module_files,
            &package.to_string(),
            || {
                let mut files = self
                    .route_read(|| self.files.files_in_package(package))
                    .map(|answer| answer.value)
                    .unwrap_or_default();
                if let Some(short_name) = package.rsplit('.').next().filter(|name| !name.is_empty())
                {
                    files.extend(
                        self.module_declarations_named(short_name)
                            .get(package)
                            .into_iter()
                            .flatten()
                            .cloned(),
                    );
                }
                files.sort();
                files.dedup();
                Ok::<_, std::convert::Infallible>(WalkFill::settled(files))
            },
        )
        .unwrap_or_else(|never| match never {})
    }

    pub(crate) fn module_declarations_named(&self, short_name: &str) -> Walked<ModuleDeclarations> {
        self.cached_walk_value(
            |c| &c.module_declarations,
            &short_name.to_string(),
            || {
                self.caches
                    .module_declaration_lookups
                    .fetch_add(1, AtomicOrdering::Relaxed);
                let mut by_package: HashMap<String, Vec<ProjectFile>> = HashMap::default();
                for declaration in self.analyzer.lookup_candidates_by_identifier(short_name) {
                    if !declaration.is_module() || !self.is_analyzed(declaration.source()) {
                        continue;
                    }
                    by_package
                        .entry(declaration.fq_name())
                        .or_default()
                        .push(declaration.source().clone());
                }
                by_package
            },
        )
    }

    pub fn files_for_module(&self, module: &ModuleKey) -> Walked<Vec<ProjectFile>> {
        self.files_in_module_package(&module.package())
    }

    /// Possible declaring files, from the indexed parent module and the
    /// physical path. Check their source availability for coverage. A candidate
    /// does not witness any owner root.
    pub(crate) fn parent_candidates_of(
        &self,
        file: &ProjectFile,
    ) -> RustRoutedAnswer<Vec<ProjectFile>> {
        let identity = self.queries.path_identity_of(file);
        let module = self.queries.module_key_of(file, &identity.package);
        let mut candidates = path_parent_candidates(file);
        let mut complete = true;
        if let Some(parent) = module.parent() {
            let indexed = self.files_for_module(&parent);
            complete = indexed.is_closed();
            candidates.extend(indexed.iter().cloned());
        }
        candidates.retain(|candidate| candidate != file);
        candidates.sort();
        candidates.dedup();
        RustRoutedAnswer {
            value: candidates,
            complete,
        }
    }

    /// The crate roots that own `file`, through any chain of `mod name;` edges.
    pub fn owner_roots_of(
        &self,
        file: &ProjectFile,
    ) -> Result<Walked<Vec<ProjectFile>>, RustCargoRouteError> {
        self.cached_walk(
            |c| &c.owner_roots,
            file,
            || {
                let admission = self.analyzed_candidate(file);
                let mut ownership_open = !admission.complete;
                let mut roots = Vec::new();
                if admission.value {
                    let routes = self.file_routes(file);
                    let (mut witnessed, complete) = routes.owner_roots(file);
                    ownership_open |= !complete;
                    let identity = self.queries.path_identity_of(file);
                    if complete && identity.package == identity.crate_root_package {
                        roots.push(file.clone());
                    }
                    let (detached, detached_complete) = routes.detached_owners();
                    ownership_open |= !detached_complete;
                    for (root, active) in detached {
                        let identity = self.queries.path_identity_of(root);
                        if *active && identity.package == identity.crate_root_package {
                            witnessed.push(root.clone());
                        } else {
                            ownership_open = true;
                        }
                    }
                    for root in witnessed {
                        if matches!(
                            source_membership_with_completion(self.analyzer, &root),
                            SelectedSourceMembership::Selected(_)
                        ) {
                            roots.push(root);
                        } else {
                            ownership_open = true;
                        }
                    }

                    let parents = self.parent_candidates_of(file);
                    ownership_open |= !parents.complete;
                    for parent in parents.value {
                        if self.cancelled() {
                            return Err(RustCargoRouteError::Cancelled);
                        }
                        ownership_open |= !self.analyzed_candidate(&parent).complete;
                    }
                }
                if self.cancelled() {
                    return Err(RustCargoRouteError::Cancelled);
                }
                roots.sort();
                roots.dedup();
                // A found root does not close ownership: another target that
                // owns this module may sit outside the selection.
                if ownership_open {
                    self.analyzer
                        .replay_route_failure(&[QueryReadIncomplete::SemanticEvidenceGap(
                        format!(
                            "Rust module ownership is incomplete in the selected sources for {:?}",
                            workspace_relative_slash_path(file.rel_path())
                        )
                        .into_boxed_str()
                        .into(),
                    )]);
                }
                Ok(WalkFill::settled(roots))
            },
        )
    }
    /// Whether one of the file's units declares a dependency under this name
    /// that its targets can use. `None` is unknown: a negative needs a
    /// complete answer.
    pub fn has_available_declared_dependency(
        &self,
        file: &ProjectFile,
        route_name: &str,
    ) -> Option<bool> {
        self.file_routes(file)
            .has_available_declared_dependency(file, route_name)
    }

    /// The crate-name question for a file that no unit's target holds: the
    /// library roots under a normalized name.
    pub(crate) fn unscoped_libraries(&self, normalized: &str) -> RustUnscopedLibraries {
        self.route_read(|| {
            self.analyzer
                .unscoped_libraries(normalized, self.keep_going)
        })
        .unwrap_or_else(|_| RustUnscopedLibraries::incomplete(Vec::new()))
    }

    pub(crate) fn resolve_crate_root_file(
        &self,
        file: &ProjectFile,
        specifier: &str,
    ) -> Option<ProjectFile> {
        self.file_routes(file)
            .resolve_crate_root_file_or_unscoped(file, specifier, &|name| {
                self.unscoped_libraries(name)
            })
    }

    /// Whether `first` belongs to `file`'s Rust 2018+ extern prelude: a
    /// standard-library extern crate, a declared available Cargo dependency, or
    /// a crate root reachable from `file` (which already scopes a package's own
    /// library name to non-library targets).
    pub fn is_in_extern_prelude(&self, file: &ProjectFile, first: &str) -> bool {
        crate::owner_proof::rust_sysroot_extern_prelude_name(first)
            || self.has_available_declared_dependency(file, first) == Some(true)
            || self.resolve_crate_root_file(file, first).is_some()
    }

    /// Whether any crate root owning `file` declares `extern crate X as <first>;`
    /// (binding `<first>` at crate root to a different crate or `self`), or
    /// whether crate-root bindings cannot be read (failing closed to `true`).
    pub fn crate_root_has_extern_crate_alias_for(
        &self,
        file: &ProjectFile,
        first: &str,
    ) -> Result<bool, RustCargoRouteError> {
        let roots = self.file_routes(file).target_roots(file);
        if roots.is_empty() {
            return Ok(true);
        }
        for root in &roots {
            if !self.is_analyzed(root) || self.queries.facts_of(root)?.is_none() {
                return Ok(true);
            }
            let root_package = &self.queries.path_identity_of(root).package;
            let root_module = self.queries.module_key_of(root, root_package);
            let bindings = self.queries.import_bindings_of(root)?;
            let shadowed = bindings.iter().any(|binding| {
                binding.is_extern_crate
                    && !binding.extent.is_local_only()
                    && binding.importer_module == root_module
                    && binding.local_name.named().is_some_and(|local| {
                        crate::imports::rust_binding_name_matches(local, first)
                    })
                    && !matches!(
                        binding.path.as_slice(),
                        [original] if crate::imports::rust_binding_name_matches(original, first)
                    )
            });
            if shadowed {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Read the selected crate roots' prelude controls and any controls in the
    /// current module file. No workspace-wide prelude index is retained.
    pub fn implicit_prelude_contains_type(
        &self,
        file: &ProjectFile,
        name: &str,
    ) -> Result<bool, RustCargoRouteError> {
        let routes = self.file_routes(file);
        let mut roots = routes.target_roots(file);
        if roots.is_empty()
            && !crate::rust_paths::rust_file_is_actual_crate_root_with(self.analyzer, file)?
        {
            // As in standard_macro_prelude_enabled: a partial answer cannot
            // say that no target holds the file.
            return if routes.is_complete() {
                Ok(false)
            } else {
                Err(RustCargoRouteError::Unavailable)
            };
        }
        roots.push(file.clone());
        roots.sort_unstable();
        roots.dedup();
        for root_file in roots {
            if self.cancelled() {
                return Err(RustCargoRouteError::Cancelled);
            }
            let Some(prepared) = self.analyzer.prepared_syntax(self.token, &root_file) else {
                return Err(RustCargoRouteError::Unavailable);
            };
            if !crate::syntax::rust_implicit_prelude_contains_type(
                prepared.tree().root_node(),
                prepared.source(),
                name,
            ) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Coverage is derived from the typed route products this walker observed.
    /// A hit observes its own completion before returning its value.
    pub fn routes_are_complete(&self) -> bool {
        self.observed.get().is_closed()
    }
}

/// Declaring-file candidates derived from `file`'s own path.
///
/// `probed_module_files_from_segments` builds a child path as
/// `module_root / segments`, where `module_root` is the declaring file's
/// directory when its stem is `lib`, `main` or `mod` and its directory plus
/// stem otherwise, optionally under a `src` prefix. Inverting that for one
/// child means trying every prefix of the child's own module path as the
/// declaring file's `module_root`, which is four candidate files per level.
fn path_parent_candidates(file: &ProjectFile) -> Vec<ProjectFile> {
    let relative = file.rel_path();
    let Some(stem) = relative.file_stem().and_then(OsStr::to_str) else {
        return Vec::new();
    };
    let directory = relative.parent().unwrap_or(Path::new(""));
    let module_path: PathBuf = if stem == "mod" {
        directory.to_path_buf()
    } else {
        directory.join(stem)
    };
    let components: Vec<&OsStr> = module_path.iter().collect();
    let mut roots: Vec<&[&OsStr]> = vec![components.as_slice()];
    if components.first() == Some(&OsStr::new("src")) {
        roots.push(&components[1..]);
    }
    let mut candidates = Vec::new();
    for base in roots {
        for length in 0..base.len() {
            let mut prefix = PathBuf::new();
            for component in &base[..length] {
                prefix.push(component);
            }
            for declaring_stem in ["lib", "main", "mod"] {
                candidates.push(file.with_rel_path(prefix.join(format!("{declaring_stem}.rs"))));
            }
            if length > 0 {
                candidates.push(file.with_rel_path(prefix.with_extension("rs")));
            }
        }
    }
    candidates
}

/// Compiler-provided extern prelude names.
pub fn rust_sysroot_extern_prelude_name(name: &str) -> bool {
    matches!(name, "std" | "core" | "alloc" | "proc_macro" | "test")
}
