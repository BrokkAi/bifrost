//! Function calls proven never to return, for the control view's phase-A
//! facts. Macros are decided elsewhere and never reach this module.
//!
//! A call cuts only when the structured resolver names every possible
//! immediate target and each one is proven by one of:
//!
//! - a workspace function whose persisted signature declares `-> !` and that
//!   is not `async` and not a trait or trait-impl member (see
//!   `rust_function_never_returns`); or
//! - an external callee, bound by an exact resolver proof, whose uniquely
//!   matched authored summary of an exactly bound pack asserts that its
//!   normal continuation is absent, as `search/effects.rs` reads it.
//!
//! Resolution is the expensive part (hundreds of SQL statements per call), so
//! a cheap necessary condition runs first: a call is resolved only when its
//! callee name, or the path spelling that names it, could reach a
//! never-returning declaration. A workspace name qualifies when a function so
//! named has a persisted `-> !` signature (the same predicate the proof
//! uses); an external name qualifies when an active pack summary claims an
//! absent normal continuation for a member of that name. A name-gate miss is
//! admitted to exact resolution only through bounded, per-call evidence:
//!
//! - a qualified call whose qualifier resolves to a workspace module, when
//!   that module's own imports bind the terminal name through a `pub use` or a
//!   glob `pub use`. A first segment naming an external root such as `std` or
//!   `core` is rejected before any workspace read; or
//! - a bare call whose terminal name the caller's own imports bind, which
//!   includes a `use ... as ...` binder.
//!
//! Exact resolution then follows the path, including `pub use` re-export and
//! alias chains, to the immediate target and proves it. The gate reads the
//! caller's imports, and for a qualified miss only the qualifier module's own
//! imports, never the workspace's other files.
//!
//! A spelling the gate cannot follow (an unresolved re-export, a
//! macro-generated binding) is not admitted, so the call keeps
//! its normal edge exactly as any unresolved callee is assumed to return. That
//! is a precision gap, never a proof that the call returns, and the
//! query-level advisory reports the missing evidence; it manufactures no cut
//! and no open.
//!
//! Still a known precision gap: any spelling these bounded facts do not map
//! back, for example a callee built by a macro or reached through a receiver
//! expression, is not resolved and keeps its normal edge. That is the behavior
//! without this module, so the gap costs precision, never soundness.
//!
//! `std::process::exit` and `std::process::abort` stay open until their
//! authored exact summaries (BrokkAi/bifrost-packs#464) are active.

use super::analysis::{AnalysisStop, mapping_is_synthetic, mapping_span};
use super::events::{exact_chain, node_text};
use super::*;
use crate::analyzer::ImportInfo;
use crate::analyzer::semantic::{
    CallInvocationMode, CallSiteId, ControlContinuation, ProcedureSemantics,
};
use crate::analyzer::semantic_model::{
    ResolvedActiveSemanticModels, SemanticModelMatchDisposition,
};
use crate::analyzer::usages::CallRelationLimits;
use crate::analyzer::usages::effects::{
    ExactCallTargetsStop, ModeledProcedureKey, exact_rust_call_targets_for_spans,
};
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use brokk_bifrost_rust::macro_matcher::StandardMacroIdentity;
use tree_sitter::Node;

/// Most targets one call may name before its target set counts as truncated.
const MAX_TARGETS_PER_CALL: usize = 8;

#[cfg(test)]
thread_local! {
    /// A test lowers the limit to exercise the refusal on a small call.
    pub(super) static TARGET_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(MAX_TARGETS_PER_CALL) };
}

fn max_targets_per_call() -> usize {
    #[cfg(test)]
    return TARGET_LIMIT.with(std::cell::Cell::get);
    #[cfg(not(test))]
    MAX_TARGETS_PER_CALL
}

#[cfg(test)]
thread_local! {
    /// Resolution batches issued, and call spans they carried.
    pub(super) static LOOKUP_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static LOOKUP_SPANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a call expression's callee spells: its terminal name, the module path
/// that qualifies it, and the first segment of that path. A bare identifier or
/// a receiver call has no module path. A callee that is not one of those (a
/// call result, a parenthesized expression) has no name and cannot be resolved
/// to a declaration by name.
struct CalleePath<'s> {
    name: &'s str,
    /// The path before the terminal, joined with `::`, when the callee is a
    /// scoped path whose leading segments are a plain module chain.
    module_path: Option<String>,
    /// The first segment of `module_path`, for rejecting external roots
    /// without resolving anything.
    root: Option<&'s str>,
    /// The callee is a bare identifier, not a path or a receiver call.
    bare: bool,
}

fn callee_path<'s>(call: Node<'_>, source: &'s str) -> Option<CalleePath<'s>> {
    let mut callee = call.child_by_field_name("function")?;
    loop {
        callee = match callee.kind() {
            "generic_function" => callee.child_by_field_name("function")?,
            "scoped_identifier" => {
                // The terminal name is a field of the scoped identifier even
                // when the leading path is not a plain module chain, such as
                // the `bracketed_type` of `<Concrete as Trait>::halt()`. Take
                // it independently so the name check still runs; only the
                // module qualifier is optional.
                let name = callee.child_by_field_name("name")?;
                let segments = brokk_bifrost_rust::graph_support::rust_path_segments(callee);
                let module_path = segments.as_ref().and_then(|segments| {
                    (segments.len() >= 2).then(|| {
                        segments[..segments.len() - 1]
                            .iter()
                            .map(|segment| node_text(source, *segment))
                            .collect::<Vec<_>>()
                            .join("::")
                    })
                });
                let root = segments
                    .as_ref()
                    .and_then(|segments| segments.first().copied())
                    .map(|segment| node_text(source, segment));
                return Some(CalleePath {
                    name: node_text(source, name),
                    module_path,
                    root,
                    bare: false,
                });
            }
            "field_expression" => {
                let field = callee.child_by_field_name("field")?;
                return matches!(field.kind(), "identifier" | "field_identifier").then(|| {
                    CalleePath {
                        name: node_text(source, field),
                        module_path: None,
                        root: None,
                        bare: false,
                    }
                });
            }
            "identifier" | "field_identifier" => {
                return Some(CalleePath {
                    name: node_text(source, callee),
                    module_path: None,
                    root: None,
                    bare: true,
                });
            }
            _ => return None,
        };
    }
}

/// External crate roots the gate rejects before any declaration read. A local
/// module shadowing one of these names is the known #16783 miss and stays
/// assumed to return.
fn is_external_path_root(root: &str) -> bool {
    matches!(root, "std" | "core" | "alloc" | "proc_macro" | "test")
}

/// Map a stopped module resolution onto the gate's stop vocabulary. A stop is
/// reported exactly like a stop of exact resolution: cancellation ends the
/// analysis, an unavailable input becomes an open row.
fn module_resolution_stop(
    error: brokk_bifrost_rust::graph_support::ReferenceContextError,
) -> CallStop {
    cargo_route_stop(brokk_bifrost_rust::graph_support::RustCargoRouteError::from(error))
}

fn cargo_route_stop(error: brokk_bifrost_rust::graph_support::RustCargoRouteError) -> CallStop {
    match error {
        brokk_bifrost_rust::graph_support::RustCargoRouteError::Cancelled => CallStop::Cancelled,
        brokk_bifrost_rust::graph_support::RustCargoRouteError::Unavailable => {
            CallStop::Unavailable
        }
    }
}

/// The dotted package of the module a written qualifier names, in the same
/// spelling `rust_module_extents` and import owners use. `None` when the
/// written path is not a module path this gate can place.
fn module_package_for_qualifier(
    rust: &dyn brokk_bifrost_rust::graph_support::RustSource,
    caller: &ProjectFile,
    module_path: &str,
) -> Option<String> {
    let file_package = brokk_bifrost_rust::declarations::rust_package_name_with(
        rust.crate_naming_caches(),
        caller,
    );
    let crate_package = brokk_bifrost_rust::imports::rust_crate_root_package_with(
        rust.crate_naming_caches(),
        caller,
    );
    let first = module_path.split("::").next()?;
    let resolved = brokk_bifrost_rust::imports::resolve_rust_module_path_with_crate(
        &file_package,
        &crate_package,
        module_path,
    )?;
    if matches!(first, "crate" | "self" | "super") {
        Some(resolved)
    } else {
        // The shared resolver joins unrooted segments with dots but does not
        // prefix the file's package; extents and import owners do.
        Some(format!("{file_package}.{resolved}"))
    }
}

/// The module path an import binding `root` names when the import's own path
/// is rooted at `crate`, `self` or `super`. This needs no declarations and is
/// therefore checked before the caller's declaration set is read.
fn anchored_import_module_path(
    module_path: &str,
    root: &str,
    imports: &[ImportInfo],
) -> Option<String> {
    let import = imports
        .iter()
        .find(|import| !import.is_wildcard && import.local_name() == Some(root))?;
    let import_path = import.path.as_ref()?;
    let first = import_path.segments.first()?;
    if !matches!(first.as_str(), "crate" | "self" | "super") {
        return None;
    }
    let mut identity = import_path.segments.join("::");
    identity.push_str(module_path.strip_prefix(root)?);
    Some(identity)
}

/// The names one module's own imports bind, plus whether it has a glob
/// import. A qualified call is admitted only when this surface binds its
/// terminal name.
#[derive(Default)]
struct ModuleReexports {
    names: std::collections::HashSet<String>,
    glob: bool,
}

/// How a check about one callee ended. A check that finished is an answer,
/// whatever it found; a check that did not finish is a stop, and nothing may
/// be concluded from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Yes,
    No,
    /// A check that finished without affirmative evidence either way: the
    /// declaration is one the check cannot judge, such as a trait item.
    Unknown,
    Stopped(CallStop),
}

/// Why a never-return check did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallStop {
    Cancelled,
    Truncated,
    Budget,
    Unavailable,
}

impl CallStop {
    fn of_cause(cause: crate::analyzer::read_ledger::DerivationExecutionCause) -> Self {
        use crate::analyzer::read_ledger::DerivationExecutionCause as Cause;
        match cause {
            Cause::Cancelled => Self::Cancelled,
            Cause::Budget => Self::Budget,
            Cause::Snapshot | Cause::Provider => Self::Unavailable,
        }
    }

    fn of_targets(stop: ExactCallTargetsStop) -> Self {
        match stop {
            ExactCallTargetsStop::Cancelled => Self::Cancelled,
            ExactCallTargetsStop::Truncated => Self::Truncated,
            ExactCallTargetsStop::Budget => Self::Budget,
            ExactCallTargetsStop::Unavailable => Self::Unavailable,
        }
    }

    /// The open kind and reason a row after the call carries.
    fn open(self) -> (GuardedPathOpenKind, &'static str) {
        match self {
            Self::Cancelled => unreachable!("cancellation is returned, not reported as an open"),
            Self::Truncated => (
                GuardedPathOpenKind::BudgetExceeded,
                "its target set exceeded the per-call target limit",
            ),
            Self::Budget => (
                GuardedPathOpenKind::BudgetExceeded,
                "a resolution work budget stopped it",
            ),
            Self::Unavailable => (
                GuardedPathOpenKind::SemanticGap,
                "an input it needs was unavailable",
            ),
        }
    }
}

/// What the never-return check of one procedure decided.
#[derive(Default)]
pub(super) struct CallProofs {
    /// Calls whose normal continuation is proven absent.
    pub(super) cut: Vec<CallSiteId>,
    /// Calls whose check did not finish, so their normal continuation is kept
    /// without being proven. Rows after such a call are not complete.
    pub(super) unproven: Vec<(CallSiteId, GuardedPathOpenKind, String)>,
}

/// Query-scope memo of what the name filter and the proof learned, shared by
/// every procedure a query analyzes. A name such as `new` can have a
/// declaration in many files; deciding it once per query, not once per
/// procedure, keeps the facts checks at one per declaration. The memo lives
/// for one guarded-paths execution, which runs under one read attribution, so
/// the reads of each first answer belong to the query that reuses it. A check
/// that stopped is not memoized: a later procedure asks again.
#[derive(Default)]
pub(super) struct CallNameCache {
    workspace: HashMap<String, bool>,
    pack: HashMap<String, bool>,
    imports: HashMap<ProjectFile, Arc<Vec<ImportInfo>>>,
    /// Whether a caller file declares a module of a given name, keyed by
    /// (file, name). A Name answer, not a whole-file declaration set.
    declared_module_names: HashMap<(ProjectFile, String), bool>,
    /// The import-bound names of each (caller file, module path) qualifier,
    /// and whether the module has a glob import. Charged to the resident
    /// budget by its real retained size before it is kept; a refused
    /// admission computes the surface for that call instead.
    qualified_reexports: HashMap<(ProjectFile, String), Arc<ModuleReexports>>,
    models: Option<Option<Arc<ResolvedActiveSemanticModels>>>,
    proven_functions: HashMap<crate::analyzer::CodeUnit, Verdict>,
    /// The never-returning functions of each declaring file, read once per
    /// query, so a file with many functions is indexed once and every name
    /// lookup into it is direct.
    never_units: HashMap<ProjectFile, Arc<std::collections::HashSet<crate::analyzer::CodeUnit>>>,
}

#[cfg(test)]
thread_local! {
    /// A test makes every optional memo admission refuse, as a tiny resident
    /// budget would.
    pub(super) static REFUSE_MEMO: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
    /// Workspace identifier searches the name filter ran.
    pub(super) static WORKSPACE_SEARCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Files whose imports the name filter read.
    pub(super) static IMPORT_FILES_LOADED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Module-discovery calls the qualified gate ran.
    pub(super) static MODULE_DISCOVERIES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Whole-file declaration sets the qualified gate materialized. The gate
    /// now uses the name-keyed lookup below, so no path increments this.
    pub(super) static DECLARATION_FILES_READ: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Name-keyed "does the caller file declare module X" lookups.
    pub(super) static DECLARATION_NAME_LOOKUPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// Times the memo gave its residency back before the next file window.
    pub(super) static FILE_INDEX_YIELDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Times a required admission dropped the memo to make room.
    pub(super) static MEMO_YIELDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The never-return memo with its resident accounting, shared by a query's
/// procedures and by the account's yield hook.
#[derive(Default)]
pub(super) struct CallMemo {
    pub(super) names: std::cell::RefCell<CallNameCache>,
    /// Optional residency the entries hold, in all.
    pub(super) bytes: std::cell::Cell<usize>,
    /// The part of `bytes` held by per-file indexes.
    pub(super) file_index_bytes: std::cell::Cell<usize>,
    /// Set once a required admission starved the memo: it stays empty and
    /// refuses entries for the rest of the query.
    pub(super) off: std::cell::Cell<bool>,
}

impl CallMemo {
    /// Record an admitted entry.
    pub(super) fn charged(&self, entry: MemoEntry, bytes: usize) {
        self.bytes.set(self.bytes.get() + bytes);
        if entry == MemoEntry::FileIndex {
            self.file_index_bytes
                .set(self.file_index_bytes.get() + bytes);
        }
    }

    /// Give back the per-file indexes and keep the name answers. A yield made
    /// only to make room for the next file window: the memo stays on and the
    /// indexes are rebuilt for whichever file needs them.
    pub(super) fn yield_file_indexes(
        &self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut super::super::semantic::SemanticQueryContext<'_>,
    ) {
        let held = self.file_index_bytes.replace(0);
        if held == 0 {
            return;
        }
        self.names.borrow_mut().clear_file_indexes();
        self.bytes.set(self.bytes.get() - held);
        account.release_using(semantic, held);
        #[cfg(test)]
        FILE_INDEX_YIELDS.with(|n| n.set(n.get() + 1));
    }

    /// Give back every entry and keep the memo empty for the rest of the query.
    /// A pure cache: the next lookup computes its answer again.
    pub(super) fn yield_all(
        &self,
        account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
        semantic: &mut super::super::semantic::SemanticQueryContext<'_>,
    ) {
        let held = self.bytes.replace(0);
        self.file_index_bytes.set(0);
        if held == 0 {
            return;
        }
        self.names.borrow_mut().clear();
        account.release_using(semantic, held);
        self.off.set(true);
        #[cfg(test)]
        MEMO_YIELDS.with(|n| n.set(n.get() + 1));
    }
}

/// How an admission to the query's resident account is held. A required
/// allocation that is refused stops the analysis; an optional one is a cache
/// entry whose refusal only means it is not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Residency {
    Required,
    Optional(MemoEntry),
}

/// Admits bytes of memo entries as optional resident bytes. A refusal keeps
/// nothing reserved and reports nothing: the caller computes the answer again.
pub(super) type Admit<'a> = &'a mut dyn FnMut(MemoEntry, usize) -> bool;

/// What a memo entry is, for the account that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MemoEntry {
    /// An answer to a name question (a bool or a verdict): small, and the answer
    /// itself, so it stays valid across file windows.
    Name,
    /// An index of one file's facts or imports: the large part, rebuilt on demand.
    FileIndex,
}

/// Bytes charged for one memo entry: its key text, payload and a table slot.
fn entry_bytes(key_bytes: usize, payload: usize) -> usize {
    key_bytes.saturating_add(payload).saturating_add(64)
}

impl CallNameCache {
    /// Drop the per-file indexes and keep the name answers. A name answer is the
    /// answer, so it does not depend on the file index that produced it.
    pub(super) fn clear_file_indexes(&mut self) {
        // Replace, do not `clear`: the caller has already released the charge
        // for the entries and their table slots, so a kept allocation would
        // stay resident and uncharged. `HashMap::new` is not available for
        // the fast hasher, so take the maps and leave `Default` empties.
        std::mem::take(&mut self.imports);
        std::mem::take(&mut self.qualified_reexports);
        std::mem::take(&mut self.never_units);
    }

    /// Drop every retained entry. The memo is a pure cache: the next lookup
    /// computes its answer again.
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Whether a call spelled `path` in `file` may reach a never-returning
    /// declaration.
    #[allow(clippy::too_many_arguments)]
    fn may_diverge(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        path: &CalleePath<'_>,
        admit: Admit<'_>,
        cancellation: &CancellationToken,
    ) -> Verdict {
        if cancellation.is_cancelled() {
            return Verdict::Stopped(CallStop::Cancelled);
        }
        let mut names = vec![path.name.to_owned()];
        let imports = self.imports_for(analyzer, token, file, admit);
        // The caller's own import facts, the only ones rule (b) may consult.
        let caller_binds_terminal = imports
            .iter()
            .any(|import| !import.is_wildcard && import.local_name() == Some(path.name));
        // The original name behind a `use ... as name` binder.
        names.extend(
            imports
                .iter()
                .filter(|import| import.alias.as_deref() == Some(path.name))
                .filter_map(|import| {
                    import
                        .identifier
                        .as_deref()
                        .or_else(|| {
                            import
                                .path
                                .as_ref()
                                .and_then(|path| path.segments.last())
                                .map(String::as_str)
                        })
                        .map(str::to_owned)
                }),
        );
        let mut stopped = None;
        for candidate in &names {
            if self.pack_claims_absence(analyzer, candidate, admit) {
                return Verdict::Yes;
            }
            match self.workspace_declares_never(analyzer, candidate, admit) {
                Verdict::Yes => return Verdict::Yes,
                Verdict::No | Verdict::Unknown => {}
                Verdict::Stopped(stop) => stopped = Some(stop),
            }
        }
        // The direct name checks did not settle it. A qualified call reaches
        // module discovery only when the caller's own declarations or imports
        // prove its first segment can name a workspace module; everything
        // else, including std paths, prelude types and imported types, is a
        // normal miss that reads no workspace. Discovery then admits only when
        // that module binds the terminal name through a public import or glob
        // re-export; a module that declares the function directly would have
        // passed the name gate above. A bare call is admitted when the
        // caller's own imports bind its terminal name.
        let discovery_path = self.workspace_module_evidence(analyzer, file, path, &imports, admit);
        let qualified_admission = match (path.module_path.as_deref(), discovery_path) {
            (Some(module_path), Some(identity_path)) => match self.module_reexports_name(
                analyzer,
                token,
                file,
                module_path,
                &identity_path,
                path.name,
                admit,
                cancellation,
            ) {
                Ok(admitted) => admitted,
                Err(stop) => return Verdict::Stopped(stop),
            },
            _ => false,
        };
        if cancellation.is_cancelled() {
            return Verdict::Stopped(CallStop::Cancelled);
        }
        if qualified_admission || (path.bare && caller_binds_terminal) {
            return Verdict::Yes;
        }
        stopped.map_or(Verdict::No, Verdict::Stopped)
    }

    /// The import facts of one file, read once per query. Kept only if it fits;
    /// otherwise the next question reads that file again.
    fn imports_for(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        admit: Admit<'_>,
    ) -> Arc<Vec<ImportInfo>> {
        if let Some(imports) = self.imports.get(file) {
            return Arc::clone(imports);
        }
        #[cfg(test)]
        IMPORT_FILES_LOADED.with(|count| count.set(count.get() + 1));
        let loaded = Arc::new(
            analyzer
                .import_analysis_provider_for_file(file)
                .map(|provider| provider.import_info_of(token, file))
                .unwrap_or_default(),
        );
        let bytes = loaded.iter().fold(
            entry_bytes(file.rel_path().as_os_str().len(), 0),
            |sum, import| sum.saturating_add(entry_bytes(import.raw_snippet.len(), 128)),
        );
        if admit(MemoEntry::FileIndex, bytes) {
            self.imports.insert(file.clone(), Arc::clone(&loaded));
        }
        loaded
    }

    /// Whether one caller file declares a module named `name`, through the
    /// name-keyed declaration lookup. Memoized as a Name answer per
    /// (file, name); no whole-file declaration set is materialized.
    fn declared_module_named(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        name: &str,
        admit: Admit<'_>,
    ) -> bool {
        let key = (file.clone(), name.to_owned());
        if let Some(known) = self.declared_module_names.get(&key) {
            return *known;
        }
        #[cfg(test)]
        DECLARATION_NAME_LOOKUPS.with(|count| count.set(count.get() + 1));
        let found = analyzer
            .declarations_named(file, name)
            .iter()
            .any(|unit| unit.is_module());
        let bytes = entry_bytes(
            file.rel_path().as_os_str().len().saturating_add(name.len()),
            1,
        );
        if admit(MemoEntry::Name, bytes) {
            self.declared_module_names.insert(key, found);
        }
        found
    }

    /// The caller-file evidence that a qualified callee's first segment could
    /// name a workspace module, and the module path discovery should resolve.
    ///
    /// Bare and receiver calls return before any lookup. External roots are
    /// rejected before any declaration read. An anchored import needs no
    /// declaration read; every other unrooted qualifier asks the name-keyed
    /// per-file lookup once, and the caller's whole declaration set is never
    /// materialized.
    fn workspace_module_evidence(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        path: &CalleePath<'_>,
        imports: &[ImportInfo],
        admit: Admit<'_>,
    ) -> Option<String> {
        let module_path = path.module_path.as_deref()?;
        let root = path.root?;
        if matches!(root, "crate" | "self" | "super") {
            return Some(module_path.to_owned());
        }
        if is_external_path_root(root) {
            return None;
        }
        if let Some(identity) = anchored_import_module_path(module_path, root, imports) {
            return Some(identity);
        }
        if self.declared_module_named(analyzer, file, root, admit) {
            return Some(module_path.to_owned());
        }
        let import = imports
            .iter()
            .find(|import| !import.is_wildcard && import.local_name() == Some(root))?;
        let import_path = import.path.as_ref()?;
        let first = import_path.segments.first()?;
        if is_external_path_root(first) {
            return None;
        }
        if !matches!(first.as_str(), "crate" | "self" | "super")
            && !self.declared_module_named(analyzer, file, first, admit)
        {
            return None;
        }
        let mut identity = import_path.segments.join("::");
        identity.push_str(module_path.strip_prefix(root)?);
        Some(identity)
    }

    /// Whether the module the qualifier names binds `name` through one of its
    /// own imports: a `pub use ... [as name]` or a glob `pub use`. Reads only
    /// the files that module resolves to, never the workspace's other files.
    ///
    /// The module's import-bound names are memoized per (caller file, module
    /// path); the terminal-name verdict is then evaluated per call. The entry
    /// is charged by its real retained size before it is kept; a refused
    /// admission computes the surface again for that call.
    #[allow(clippy::too_many_arguments)]
    fn module_reexports_name(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &ProjectFile,
        module_path: &str,
        identity_path: &str,
        name: &str,
        admit: Admit<'_>,
        cancellation: &CancellationToken,
    ) -> Result<bool, CallStop> {
        let key = (caller.clone(), module_path.to_owned());
        if let Some(surface) = self.qualified_reexports.get(&key) {
            return Ok(surface.glob || surface.names.contains(name));
        }
        let surface = Arc::new(self.module_reexport_surface(
            analyzer,
            token,
            caller,
            identity_path,
            cancellation,
        )?);
        let payload = std::mem::size_of::<Arc<ModuleReexports>>()
            .saturating_add(std::mem::size_of::<ModuleReexports>())
            .saturating_add(
                surface
                    .names
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>()),
            )
            .saturating_add(
                surface
                    .names
                    .iter()
                    .map(String::capacity)
                    .fold(0usize, usize::saturating_add),
            );
        let bytes = entry_bytes(
            caller
                .rel_path()
                .as_os_str()
                .len()
                .saturating_add(module_path.len()),
            payload,
        );
        let admitted = surface.glob || surface.names.contains(name);
        if admit(MemoEntry::FileIndex, bytes) {
            self.qualified_reexports.insert(key, surface);
        }
        Ok(admitted)
    }

    /// The import-bound names of one module qualifier and whether it has a
    /// glob import, counting only imports whose owning module is the target
    /// module itself. A nested inline module's glob or import does not count.
    fn module_reexport_surface(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        caller: &ProjectFile,
        module_path: &str,
        cancellation: &CancellationToken,
    ) -> Result<ModuleReexports, CallStop> {
        let mut surface = ModuleReexports::default();
        let Some(rust) = analyzer.rust_fact_source() else {
            return Err(CallStop::Unavailable);
        };
        let Some(target_module) = module_package_for_qualifier(rust, caller, module_path) else {
            return Ok(surface);
        };
        #[cfg(test)]
        MODULE_DISCOVERIES.with(|count| count.set(count.get() + 1));
        let module_files = brokk_bifrost_rust::graph_support::resolve_module_files_while(
            rust,
            token,
            caller,
            module_path,
            &|| !cancellation.is_cancelled(),
        )
        .map_err(module_resolution_stop)?;
        for module_file in module_files {
            if cancellation.is_cancelled() {
                return Err(CallStop::Cancelled);
            }
            let Some(syntax) = rust.prepared_syntax(token, &module_file) else {
                return Err(CallStop::Unavailable);
            };
            let file_module = brokk_bifrost_rust::declarations::rust_package_name_with(
                rust.crate_naming_caches(),
                &module_file,
            );
            let root = syntax.tree().root_node();
            let source = syntax.source();
            // Only a module that actually exists in this file contributes; a
            // qualifier that names no module is an ordinary miss.
            let exists =
                brokk_bifrost_rust::imports::rust_module_extents(root, source, &file_module)
                    .iter()
                    .any(|(module, _, _)| module == &target_module);
            if !exists {
                continue;
            }
            let projected = brokk_bifrost_rust::imports::rust_import_projection_while(
                root,
                source,
                &file_module,
                &|| !cancellation.is_cancelled(),
            )
            .map_err(cargo_route_stop)?;
            for import in projected {
                // A private import is not a re-export, even at the target
                // module's own root. Only `pub` and `pub(...)` bindings admit.
                if matches!(
                    import.import.visibility,
                    brokk_bifrost_rust::imports::RustVisibility::Private
                ) {
                    continue;
                }
                let brokk_bifrost_rust::imports::RustImportOwner::Module { module, .. } =
                    &import.owner
                else {
                    // A block-local import is not a module re-export.
                    continue;
                };
                if module != &target_module {
                    continue;
                }
                if import.import.info.is_wildcard {
                    surface.glob = true;
                } else if let Some(local_name) = import.import.info.local_name() {
                    surface.names.insert(local_name.to_owned());
                }
            }
        }
        Ok(surface)
    }

    /// `may_diverge` as a plain yes, for tests.
    #[cfg(test)]
    pub(super) fn may_diverge_for_test(
        &mut self,
        analyzer: &dyn IAnalyzer,
        token: QueryToken<'_>,
        file: &ProjectFile,
        name: &str,
        admit: Admit<'_>,
    ) -> bool {
        matches!(
            self.may_diverge(
                analyzer,
                token,
                file,
                &CalleePath {
                    name,
                    module_path: None,
                    root: None,
                    bare: true
                },
                admit,
                &CancellationToken::new()
            ),
            Verdict::Yes
        )
    }

    /// Number of retained memo entries, for tests.
    #[cfg(test)]
    pub(super) fn retained_entries_for_test(&self) -> usize {
        self.workspace.len()
            + self.pack.len()
            + self.imports.len()
            + self.declared_module_names.len()
            + self.qualified_reexports.len()
            + self.never_units.len()
            + self.proven_functions.len()
    }

    /// Whether a workspace function with this identifier has a persisted
    /// `-> !` signature. Only the signature predicate runs here; the proof of
    /// a cut re-checks closedness and `async` on the exact resolved target.
    /// Each declaring file's facts are read through a recorded read, for a
    /// negative answer too: a callee that later becomes `-> !` must
    /// invalidate a cached unit that found it returning.
    fn workspace_declares_never(
        &mut self,
        analyzer: &dyn IAnalyzer,
        identifier: &str,
        admit: Admit<'_>,
    ) -> Verdict {
        if let Some(known) = self.workspace.get(identifier) {
            return if *known { Verdict::Yes } else { Verdict::No };
        }
        #[cfg(test)]
        WORKSPACE_SEARCHES.with(|n| n.set(n.get() + 1));
        let mut stopped = None;
        let mut found = false;
        for unit in analyzer
            .lookup_candidates_by_identifier(identifier)
            .iter()
            .filter(|unit| {
                unit.is_function() && unit.source().declaration_language() == Language::Rust
            })
        {
            match self.never_units_of(analyzer, unit.source(), admit) {
                Ok(units) if units.contains(unit) => {
                    found = true;
                    break;
                }
                Ok(_) => {}
                Err(stop) => stopped = Some(stop),
            }
        }
        // A stopped read is not kept; a refused entry is just not kept.
        if (found || stopped.is_none()) && admit(MemoEntry::Name, entry_bytes(identifier.len(), 1))
        {
            self.workspace.insert(identifier.to_owned(), found);
        }
        match (found, stopped) {
            (true, _) => Verdict::Yes,
            (false, Some(stop)) => Verdict::Stopped(stop),
            (false, None) => Verdict::No,
        }
    }

    /// The functions of `file` declared `-> !`, read once per query. The read of
    /// the file's blob is recorded by the reader. A stopped read is not kept.
    fn never_units_of(
        &mut self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        admit: Admit<'_>,
    ) -> Result<Arc<std::collections::HashSet<crate::analyzer::CodeUnit>>, CallStop> {
        if let Some(units) = self.never_units.get(file) {
            return Ok(Arc::clone(units));
        }
        match analyzer.rust_never_return_units_in_file(analyzer, file) {
            Some((units, None)) => {
                // An entry per file, empty or not, kept only if it fits.
                let bytes = units.iter().fold(
                    entry_bytes(file.rel_path().as_os_str().len(), 0),
                    |sum, unit| sum.saturating_add(unit.allocated_bytes()),
                );
                let units = Arc::new(units);
                if admit(MemoEntry::FileIndex, bytes) {
                    self.never_units.insert(file.clone(), Arc::clone(&units));
                }
                Ok(units)
            }
            Some((_, Some(cause))) => Err(CallStop::of_cause(cause)),
            None => Ok(Arc::default()),
        }
    }

    /// Whether an active pack summary claims an absent normal continuation
    /// for a member of this name. An open answer cannot rule the name out.
    fn pack_claims_absence(
        &mut self,
        analyzer: &dyn IAnalyzer,
        member: &str,
        admit: Admit<'_>,
    ) -> bool {
        if let Some(known) = self.pack.get(member) {
            return *known;
        }
        let answer = self.models(analyzer).is_some_and(|models| {
            [false, true].into_iter().any(|has_receiver| {
                match models.normal_continuation_absence_candidate_owners(
                    Language::Rust.config_label(),
                    member,
                    has_receiver,
                ) {
                    Ok(owners) => !owners.is_empty(),
                    // An open family cannot rule the name out.
                    Err(_open) => true,
                }
            })
        });
        if admit(MemoEntry::Name, entry_bytes(member.len(), 1)) {
            self.pack.insert(member.to_owned(), answer);
        }
        answer
    }

    fn models(&mut self, analyzer: &dyn IAnalyzer) -> Option<&ResolvedActiveSemanticModels> {
        self.models
            .get_or_insert_with(|| analyzer.active_semantic_models())
            .as_deref()
    }

    /// What the declaration of `function` proves about an ordinary call of it:
    /// `Yes` it never returns, `No` it returns (affirmative evidence), or
    /// `Unknown` (a trait item, an impl of one, an unreadable signature).
    fn function_never_returns(
        &mut self,
        analyzer: &dyn IAnalyzer,
        function: &crate::analyzer::CodeUnit,
        admit: Admit<'_>,
    ) -> Verdict {
        use crate::analyzer::i_analyzer::RustCallReturn;
        if let Some(known) = self.proven_functions.get(function) {
            return *known;
        }
        let verdict = match analyzer.rust_function_never_returns(analyzer, function) {
            Some((RustCallReturn::Diverges, None)) => Verdict::Yes,
            Some((RustCallReturn::Returns, None)) => Verdict::No,
            Some((RustCallReturn::Unknown, None)) | None => Verdict::Unknown,
            Some((_, Some(cause))) => return Verdict::Stopped(CallStop::of_cause(cause)),
        };
        if admit(MemoEntry::Name, entry_bytes(function.allocated_bytes(), 1)) {
            self.proven_functions.insert(function.clone(), verdict);
        }
        verdict
    }
}

/// What the never-return check decided for one call.
#[derive(Debug, PartialEq, Eq)]
enum CallDecision {
    /// Every possible target is proven never to return: cut the normal edge.
    Cut,
    /// A proven target affirmatively returns: the edge stays, whatever the
    /// omitted targets are.
    Returns,
    /// Nothing proved a cut or a return. The edge stays; with a stop the rows
    /// crossing it are open for that reason, without one the answer is simply
    /// "not proven diverging" and nothing is reported.
    Open(Option<CallStop>),
}

/// Judge one call from its targets. `verdicts` pairs each listed workspace
/// target's verdict with whether the resolver proved it a target; `external` is
/// `Some(all external arms are proven by an authored summary)` when the call
/// has external targets. A proven target that returns decides the call. Nothing
/// else decides it when the set is incomplete: an unproven candidate may not be
/// a target at all, an ordinary signature or a trait item does not show that a
/// call returns, and a target whose own check stopped decides nothing. Such a
/// target never clears a stop of the resolution.
fn decide_call(
    exhaustive: bool,
    resolution_stop: Option<CallStop>,
    verdicts: &[(Verdict, bool)],
    external: Option<bool>,
) -> CallDecision {
    let mut stopped = resolution_stop;
    let mut every_target_diverges = true;
    for &(verdict, proven) in verdicts {
        match verdict {
            Verdict::Yes => {}
            Verdict::No => {
                if proven {
                    return CallDecision::Returns;
                }
                every_target_diverges = false;
            }
            Verdict::Unknown => every_target_diverges = false,
            Verdict::Stopped(stop) => {
                stopped = stopped.or(Some(stop));
                every_target_diverges = false;
            }
        }
    }
    every_target_diverges &= external.unwrap_or(true);
    if exhaustive && every_target_diverges {
        CallDecision::Cut
    } else {
        CallDecision::Open(stopped)
    }
}

/// The calls of `procedure` whose normal continuation is proven absent, and
/// the calls whose check did not finish. `macro_calls` are the procedure's
/// macro invocations, which are never resolved here.
#[allow(clippy::too_many_arguments)]
pub(super) fn never_returning_calls(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    procedure: &SemanticProcedureValue,
    sem: &ProcedureSemantics,
    syntax: Option<&Arc<PreparedSyntaxTree>>,
    macro_calls: &HashMap<CallSiteId, StandardMacroIdentity>,
    names: &mut CallNameCache,
    admit: Admit<'_>,
    cancellation: &CancellationToken,
) -> Result<CallProofs, AnalysisStop> {
    let mut proofs = CallProofs::default();
    // Only Rust declares `-> !` in a persisted signature, and only Rust has
    // authored external summaries wired to this proof.
    if procedure.handle.artifact().key().language().language() != Language::Rust {
        return Ok(proofs);
    }
    let Some(syntax) = syntax else {
        return Ok(proofs);
    };
    let source: Arc<str> = procedure.source_arc();
    let mut sites = Vec::new();
    let mut spans = Vec::new();
    // A stop is recorded per call; cancellation ends the analysis instead.
    let stop_at = |proofs: &mut CallProofs, site: CallSiteId, stop: CallStop| match stop {
        CallStop::Cancelled => Err(AnalysisStop::Cancelled),
        stop => {
            let (kind, reason) = stop.open();
            proofs.unproven.push((
                site,
                kind,
                format!(
                    "the never-return check of this call did not finish ({reason}); rows after it keep its normal continuation without proof"
                ),
            ));
            Ok(())
        }
    };
    for call in sem.call_sites() {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        // A call with no normal continuation has nothing to cut, and a call
        // that is not an ordinary synchronous invocation does not run its
        // callee to completion here.
        if macro_calls.contains_key(&call.id)
            || !matches!(call.normal_continuation, ControlContinuation::Target(_))
            || call.invocation_mode != CallInvocationMode::Ordinary
            || !call.execution_timing.is_synchronous()
            || mapping_is_synthetic(sem, call.source)
        {
            continue;
        }
        let span = mapping_span(sem, call.source);
        let Some(path) = exact_chain(syntax.tree(), &span)
            .into_iter()
            .find(|node| node.kind() == "call_expression")
            .and_then(|node| callee_path(node, &source))
        else {
            continue;
        };
        match names.may_diverge(
            analyzer,
            token,
            procedure.file(),
            &path,
            admit,
            cancellation,
        ) {
            Verdict::No | Verdict::Unknown => continue,
            Verdict::Stopped(stop) => {
                stop_at(&mut proofs, call.id, stop)?;
                continue;
            }
            Verdict::Yes => {}
        }
        sites.push(call.id);
        spans.push(crate::analyzer::Range {
            start_byte: span.start,
            end_byte: span.end,
            start_line: 0,
            end_line: 0,
        });
    }
    if sites.is_empty() {
        return Ok(proofs);
    }
    #[cfg(test)]
    {
        LOOKUP_BATCHES.with(|count| count.set(count.get() + 1));
        LOOKUP_SPANS.with(|count| count.set(count.get() + spans.len()));
    }
    let targets = exact_rust_call_targets_for_spans(
        analyzer,
        token,
        procedure.file(),
        &spans,
        Arc::clone(&source),
        CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 1,
            max_source_bytes: source.len(),
            max_candidates: max_targets_per_call(),
        },
        Some(cancellation),
    );
    debug_assert_eq!(targets.len(), sites.len());
    for (site, set) in sites.into_iter().zip(targets) {
        if cancellation.is_cancelled() {
            return Err(AnalysisStop::Cancelled);
        }
        let mut verdicts = Vec::with_capacity(set.workspace.len());
        for function in &set.workspace {
            verdicts.push((
                names.function_never_returns(analyzer, function, admit),
                !set.unproven.contains(function),
            ));
        }
        let external = (!set.external.is_empty()).then(|| {
            names.models(analyzer).is_some_and(|models| {
                set.external
                    .iter()
                    .all(|key| authored_summary_proves_never_returns(models, key))
            })
        });
        match decide_call(
            set.exhaustive,
            set.stop.map(CallStop::of_targets),
            &verdicts,
            external,
        ) {
            CallDecision::Cut => proofs.cut.push(site),
            CallDecision::Returns => {}
            CallDecision::Open(Some(stop)) => stop_at(&mut proofs, site, stop)?,
            CallDecision::Open(None) => {}
        }
    }
    Ok(proofs)
}

/// Whether exactly one summary matches `key`, it asserts that the normal
/// continuation is absent, and the pack that supplies it is bound exactly
/// rather than approximately. This is the uniqueness rule of
/// `procedure_match_proves_normal_continuation_absent` plus the exact-binding
/// requirement, which an approximately bound pack never satisfies.
fn authored_summary_proves_never_returns(
    models: &ResolvedActiveSemanticModels,
    key: &ModeledProcedureKey,
) -> bool {
    let matched = models.procedure_summaries_for_member(
        crate::analyzer::semantic_model::ProcedureSummaryMemberKey::new(
            &key.language,
            &key.owner,
            &key.member,
            key.has_receiver,
            key.parameter_count,
        )
        .with_ruby_member_domain(key.ruby_is_static)
        .with_ruby_workspace_source_path(key.ruby_workspace_source_path.as_deref()),
    );
    matched.disposition == SemanticModelMatchDisposition::Unique
        && matches!(
            matched.records.as_slice(),
            [summary] if summary.normal_continuation_absent()
                && !summary.shard.metadata.approximate()
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16000: guarded paths crossed diverging calls and proved held values from unreachable uses"
    )]
    fn a_target_that_is_not_proven_diverging_never_clears_a_stop() {
        let stop = Some(CallStop::Truncated);
        // A kept target whose signature is ordinary (not proven diverging) with
        // a stopped resolution leaves the call open for that stop.
        assert_eq!(
            decide_call(false, stop, &[(Verdict::Unknown, true)], None),
            CallDecision::Open(stop)
        );
        assert_eq!(
            decide_call(
                false,
                stop,
                &[(Verdict::Yes, true), (Verdict::Unknown, true)],
                None
            ),
            CallDecision::Open(stop)
        );
        // With a complete resolution the same target is just not a cut.
        assert_eq!(
            decide_call(true, None, &[(Verdict::Unknown, true)], None),
            CallDecision::Open(None)
        );
        // An unproven candidate that returns, and a stopped target check,
        // keep the stop too.
        assert_eq!(
            decide_call(false, stop, &[(Verdict::No, false)], None),
            CallDecision::Open(stop)
        );
        assert_eq!(
            decide_call(
                true,
                None,
                &[(Verdict::Stopped(CallStop::Budget), true)],
                None
            ),
            CallDecision::Open(Some(CallStop::Budget))
        );
        // Only affirmative evidence of a proven target decides "returns" (an
        // `async fn` target, with any output, reads that way), and
        // only proof of every target cuts.
        assert_eq!(
            decide_call(false, stop, &[(Verdict::No, true)], None),
            CallDecision::Returns
        );
        assert_eq!(
            decide_call(true, None, &[(Verdict::Yes, true)], None),
            CallDecision::Cut
        );
        assert_eq!(
            decide_call(false, stop, &[(Verdict::Yes, true)], None),
            CallDecision::Open(stop)
        );
        assert_eq!(
            decide_call(true, None, &[(Verdict::Yes, true)], Some(false)),
            CallDecision::Open(None)
        );
    }

    fn sample_file(name: &str) -> ProjectFile {
        ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("workspace"),
            name,
        )
    }

    fn sample_import(name: &str) -> ImportInfo {
        ImportInfo {
            raw_snippet: format!("use {name};"),
            is_wildcard: false,
            is_global: false,
            identifier: Some(name.to_owned()),
            alias: None,
            path: None,
            binder_span: None,
        }
    }

    /// `yield_file_indexes` releases the whole charge for these maps, table
    /// slots included. A `clear()` that keeps the buckets would leave that
    /// memory allocated and uncharged.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16813: clear_file_indexes kept map capacity after releasing its charge"
    )]
    fn clear_file_indexes_drops_map_capacity() {
        let mut cache = CallNameCache::default();
        for index in 0..4 {
            let file = sample_file(&format!("src/f{index}.rs"));
            cache.imports.insert(
                file.clone(),
                Arc::new(vec![sample_import(&format!("n{index}"))]),
            );
            cache.qualified_reexports.insert(
                (file.clone(), format!("mod{index}")),
                Arc::new(ModuleReexports::default()),
            );
            let mut units = std::collections::HashSet::new();
            units.insert(crate::analyzer::CodeUnit::new(
                file.clone(),
                crate::analyzer::CodeUnitType::Function,
                "pkg",
                format!("fn{index}"),
            ));
            cache.never_units.insert(file, Arc::new(units));
        }
        assert!(cache.imports.capacity() > 0);
        assert!(cache.qualified_reexports.capacity() > 0);
        assert!(cache.never_units.capacity() > 0);

        cache.clear_file_indexes();

        assert_eq!(cache.imports.capacity(), 0);
        assert_eq!(cache.qualified_reexports.capacity(), 0);
        assert_eq!(cache.never_units.capacity(), 0);
    }
}
