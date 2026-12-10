//! Precise workspace-wide Python member replacement questions.
use super::PythonAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence;
use brokk_bifrost_analysis::analyzer::mutation_memo::{
    Fill, MutationScopeKey, SharedPublished, published, walk_files,
};
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::store::StoreError;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, record_workspace_authority_read,
};
use brokk_bifrost_analysis::analyzer::{
    FactSubject, IAnalyzer, Language, ProjectFile, QueryReadIncomplete, ReadKey,
    WorkspaceFactFamily, resolve_analyzer,
};
use brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot;
use brokk_bifrost_core::analyzer::project_reads::without_project_reads;
use brokk_bifrost_core::domain_memo::ReplayingRegion;
use brokk_bifrost_core::retention_budget::{BudgetedValue, RetainedBytes};
use brokk_bifrost_python::runtime_values::PythonModuleMemberMutation;
use std::collections::HashSet;

pub(super) fn answer_digest(answer: bool) -> StableDigest {
    // Only a completed scan reaches this digest. An unreadable, malformed,
    // over-budget or cancelled scan has no answer to digest (#14869).
    StableDigest::sha256([u8::from(answer)])
}

pub(super) fn module_inputs(module: &str, member: &str, answer: bool) -> AuthorityInputs<'static> {
    AuthorityInputs::Fact {
        language: Language::Python,
        subject: FactSubject::NamedMember {
            owner: module.into(),
            member: member.into(),
        },
        answer: answer_digest(answer),
    }
}

/// A completed scan certifies its fact digest. An unfinished scan has no
/// digest, so it depends on the Python source scope as a whole.
pub(super) fn module_read_inputs(
    module: &str,
    member: &str,
    answer: Option<bool>,
) -> AuthorityInputs<'static> {
    match answer {
        Some(answer) => module_inputs(module, member, answer),
        None => AuthorityInputs::SourceOf(&[Language::Python]),
    }
}

/// `Some(true)` when the walk finished and found no replacement of the member,
/// `Some(false)` for a witness, and `None` when the bounded walk stopped, so
/// the file proves nothing.
fn witness_verdict(found: Option<PythonModuleMemberMutation>) -> Option<bool> {
    match found {
        None => Some(true),
        Some(PythonModuleMemberMutation::Write(_) | PythonModuleMemberMutation::Escape(_)) => {
            Some(false)
        }
        Some(PythonModuleMemberMutation::Budget) => None,
    }
}

/// `Some(answer)` is a completed proof. `None` means no completed answer: the
/// caller cancelled, or a source, the inventory or the parse was unavailable
/// (recorded as an incomplete read), or the node budget ran out.
///
/// Inside a request, every question about one module shares one pass over the
/// workspace (see [`ModuleMutationIndex`]); outside one, each question scans.
pub(super) fn module_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    max_nodes: usize,
    keep_going: &dyn Fn() -> bool,
) -> Option<bool> {
    let requested = resolve_analyzer::<PythonAnalyzer>(analyzer).and_then(|python| {
        let memo = python.active_query_request_memo::<PythonMutationRequestMemo>()?;
        Some((python, memo))
    });
    let answer = match requested {
        Some((python, memo)) => indexed_member_mutation_free(
            analyzer, python, &memo, module, member, max_nodes, keep_going,
        ),
        None => direct_member_mutation_free(analyzer, module, member, max_nodes, keep_going),
    };
    record_module_answer(analyzer, module, member, answer)
}

/// A completed scan certifies its fact digest.
fn record_module_answer(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    answer: Option<bool>,
) -> Option<bool> {
    let answer = answer?;
    record_workspace_authority_read(
        analyzer,
        WorkspaceFactFamily::PythonModuleMemberMutation,
        module_inputs(module, member, answer),
    );
    Some(answer)
}

/// One scan of the workspace for one (module, member) pair.
fn direct_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    max_nodes: usize,
    keep_going: &dyn Fn() -> bool,
) -> Option<bool> {
    scan_sources(analyzer, keep_going, |file, root, source| {
        let source_module =
            brokk_bifrost_python::declarations::python_module_name(analyzer.project(), file);
        witness_verdict(
            brokk_bifrost_python::runtime_values::python_module_member_mutation(
                root,
                source,
                &source_module,
                module,
                member,
                max_nodes,
            ),
        )
    })
}

pub(super) fn class_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    names: &[Box<str>],
    member: &str,
) -> Option<bool> {
    let identities = names.iter().map(AsRef::as_ref).collect::<Vec<_>>();
    class_groups_mutation_free(analyzer, &[identities], member)
}

/// Preserve the aggregate scan's file-first traversal. A replacement witness
/// proves one group's negative answer immediately; success proves all groups.
/// The aggregate memo replays exactly those sufficient group certificates.
/// An unfinished scan (`None`) emits no group certificate: no witness was
/// seen, so no group's negative is proved.
pub(super) fn class_groups_mutation_free(
    analyzer: &dyn IAnalyzer,
    groups: &[Vec<&str>],
    member: &str,
) -> Option<bool> {
    assert!(
        !groups.is_empty(),
        "external classes supply an identity group"
    );
    let mut failed_group = None;
    let answer = scan_sources(analyzer, &|| true, |_, root, source| {
        let mut finished = true;
        for (index, identities) in groups.iter().enumerate() {
            match witness_verdict(
                brokk_bifrost_python::runtime_values::python_external_class_member_mutation(
                    root, source, identities, member, 65_536,
                ),
            ) {
                Some(true) => {}
                Some(false) => {
                    failed_group = Some(index);
                    return Some(false);
                }
                None => finished = false,
            }
        }
        finished.then_some(true)
    })?;
    for (index, group) in groups.iter().enumerate() {
        if answer || Some(index) == failed_group {
            let mut names = group
                .iter()
                .map(|name| Box::<str>::from(*name))
                .collect::<Vec<_>>();
            names.sort_unstable();
            names.dedup();
            record_workspace_authority_read(
                analyzer,
                WorkspaceFactFamily::PythonClassMemberMutation,
                AuthorityInputs::Fact {
                    language: Language::Python,
                    subject: FactSubject::name_group_member(names, member.into()),
                    answer: answer_digest(answer),
                },
            );
        }
    }
    Some(answer)
}

/// Both questions use the same parser-owned, bounded syntax interpretation.
///
/// `unmodified` returns `Some(true)` for a clean file, `Some(false)` for a
/// replacement witness and `None` when its bounded walk stopped. The scan ends
/// at the first witness. It ends with `None`, and an incomplete-read cause on
/// the analyzer, at the first file whose inventory, source, parse or walk is
/// unavailable before any witness. It ends with `None` and no cause when the
/// caller stops it.
fn scan_sources(
    analyzer: &dyn IAnalyzer,
    keep_going: &dyn Fn() -> bool,
    mut unmodified: impl FnMut(&ProjectFile, tree_sitter::Node<'_>, &str) -> Option<bool>,
) -> Option<bool> {
    // The answers are keyed by the analyzed Python source scope, so they read
    // exactly those files. A bifrostignored tree, such as an installed runtime
    // environment, is outside that scope: its code is what the selected models
    // describe, and its edits would not invalidate these answers (#12429).
    let project = analyzer.project();
    let files = match list_python_files(project) {
        Ok(files) => files,
        Err(cause) => {
            analyzer.record_query_incomplete(cause);
            return None;
        }
    };
    let mut parser = python_parser();
    let stopped = || !keep_going();
    let result = walk_files(&files, &stopped, |file| {
        let (snapshot, tree) = match load_file(project, &mut parser, file) {
            Ok(loaded) => loaded,
            Err(unreadable) => {
                if let Some(cause) = unreadable.cause {
                    analyzer.record_query_incomplete(cause);
                }
                return std::ops::ControlFlow::Break(None);
            }
        };
        match unmodified(file, tree.root_node(), snapshot.source()) {
            Some(true) => std::ops::ControlFlow::Continue(()),
            Some(false) => std::ops::ControlFlow::Break(Some(false)),
            None => {
                analyzer.record_query_incomplete(node_budget_gap(file));
                std::ops::ControlFlow::Break(None)
            }
        }
    })?;
    match result {
        Some(answer) => answer,
        None => keep_going().then_some(true),
    }
}

fn python_parser() -> tree_sitter::Parser {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Python grammar is compatible with the parser");
    parser
}

/// Python certifies its selected source scope instead of recording project reads.
fn list_python_files(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
) -> Result<std::collections::BTreeSet<ProjectFile>, QueryReadIncomplete> {
    without_project_reads(|| project.analyzable_files(Language::Python)).map_err(|error| {
        QueryReadIncomplete::StoreFailure(StoreError::new(format!(
            "listing the Python files to scan for member mutation failed: {error}"
        )))
    })
}

fn node_budget_gap(file: &ProjectFile) -> QueryReadIncomplete {
    QueryReadIncomplete::SemanticEvidenceGap(
        format!("the Python member-mutation scan of {file:?} exceeded its node budget").into(),
    )
}

/// A file the scan could not read or parse.
struct Unreadable {
    /// The incomplete cause the scan reports, or none when admission already
    /// reports it (a refused, binary or unreadable source).
    cause: Option<QueryReadIncomplete>,
    /// Whether the failure may not recur: an I/O error, as opposed to content
    /// (a binary or malformed file) or a refusal the file's path decides.
    /// Nothing built on a transient failure is kept for later questions.
    transient: bool,
    malformed: bool,
}

/// Python suppresses source reads and stops on the first unavailable or malformed file.
fn load_file(
    project: &dyn brokk_bifrost_core::analyzer::project::Project,
    parser: &mut tree_sitter::Parser,
    file: &ProjectFile,
) -> Result<(ProjectSourceSnapshot, tree_sitter::Tree), Unreadable> {
    // The selected view's source, not the physical file: an overlay or a
    // revision image can differ from the bytes on disk.
    let snapshot =
        without_project_reads(|| project.read_source_snapshot(file)).map_err(|error| {
            let by_content = error.kind() == std::io::ErrorKind::InvalidData
                || brokk_bifrost_core::contained_read::refusal(&error).is_some()
                || brokk_bifrost_core::contained_read::NonRegularFile::is(&error);
            // Keep this member proof open without poisoning unrelated proofs.
            Unreadable {
                cause: (!by_content && error.kind() != std::io::ErrorKind::PermissionDenied)
                    .then(|| QueryReadIncomplete::StructureUnavailable(file.clone())),
                transient: !by_content,
                malformed: false,
            }
        })?;
    // Distinguish deterministic malformed trees from parser failure.
    match parser.parse(snapshot.source(), None) {
        Some(tree) if !tree.root_node().has_error() => Ok((snapshot, tree)),
        tree => Err(Unreadable {
            cause: Some(QueryReadIncomplete::StructureUnavailable(file.clone())),
            transient: tree.is_none(),
            malformed: tree.is_some(),
        }),
    }
}

// ---------------------------------------------------------------------------
// The request-scoped index (#16276)
// ---------------------------------------------------------------------------

/// What one request knows about Python member mutation, in two layers that
/// each replay the project reads of the fill that built them. The layers live
/// in regions charged to the analyzer's retention budget and die with the
/// request: nothing here crosses requests. A charge the budget refuses leaves
/// the answer correct and only uncached.
///
/// The walk of one file depends on the module (aliases, `sys.modules` keys,
/// the names bound to it) but not on the member. So the first question about a
/// module is one pass over the workspace, and every member of that module is
/// answered from its result.
#[derive(Debug, Eq, PartialEq, Hash, Clone)]
struct MutationKey {
    scope: ReadKey,
    epoch: u64,
    generation: u64,
}

impl RetainedBytes for MutationKey {
    fn retained_bytes(&self) -> usize {
        // The scope key is a digest, not an owned structure.
        std::mem::size_of::<Self>()
    }
}

#[derive(Debug, Eq, PartialEq, Hash, Clone)]
struct IndexKey {
    key: MutationKey,
    module: Box<str>,
    max_nodes: usize,
}

impl RetainedBytes for IndexKey {
    fn retained_bytes(&self) -> usize {
        self.key.retained_bytes() + self.module.retained_bytes() + std::mem::size_of::<usize>()
    }
}

fn cause_bytes(cause: &QueryReadIncomplete) -> usize {
    std::mem::size_of::<QueryReadIncomplete>()
        + match cause {
            QueryReadIncomplete::StructureUnavailable(file) => file.retained_bytes(),
            QueryReadIncomplete::SemanticEvidenceGap(message) => message.retained_bytes(),
            QueryReadIncomplete::RouteEvidenceGap(_) => cause.retained_payload_bytes(),
            _ => 0,
        }
}

/// The sorted Python files with their module names, computed once per request
/// because neither depends on the module or the member. Probing a module name
/// opens an `__init__.py` and manifest at every ancestor of the file.
struct PythonScanFiles {
    files: Result<Vec<(ProjectFile, String)>, QueryReadIncomplete>,
}

impl RetainedBytes for PythonScanFiles {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match &self.files {
                Ok(files) => files
                    .iter()
                    .map(|(file, module)| file.retained_bytes() + module.retained_bytes())
                    .sum(),
                Err(cause) => cause_bytes(cause),
            }
    }
}

/// The first walk-order event that decides every member of one module not
/// already decided by a named write.
enum IndexStop {
    /// Every file was walked and none stops the proof.
    Finished,
    /// A file hands the module object to code the walk cannot follow, so it
    /// replaces any member.
    Escape,
    /// The inventory, a source, a parse or a node budget stopped the proof,
    /// with the incomplete cause the scan reports (none for a silent kind).
    Unavailable(Option<QueryReadIncomplete>),
    Malformed(QueryReadIncomplete),
    NodeBudget(QueryReadIncomplete),
}

/// One module's answers for every member. The files are walked in sorted order
/// up to the first one that stops the proof, which decides every member the
/// earlier files did not write: later files are never consulted, exactly as the
/// per-member scan never reads them. `named` is the union of the members that
/// the walked files write, the stopping file's writes included.
struct ModuleMutationIndex {
    named: HashSet<String>,
    stop: IndexStop,
}

impl RetainedBytes for ModuleMutationIndex {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
        // Physical heap: the set's table (its buckets hold the `String`
        // headers), each name's buffer, and the stop's cause.
        std::mem::size_of::<Self>()
            + hash_table_allocation_bytes(self.named.capacity(), std::mem::size_of::<String>())
            + self
                .named
                .iter()
                .map(|name| allocation_size(name.capacity()))
                .sum::<usize>()
            + match &self.stop {
                IndexStop::Unavailable(Some(cause))
                | IndexStop::Malformed(cause)
                | IndexStop::NodeBudget(cause) => cause_bytes(cause),
                _ => 0,
            }
    }
}

brokk_bifrost_core::domain_memo_set! {
    pub(super) struct PythonMutationRequestMemo {
        files: ReplayingRegion<MutationKey, SharedPublished<PythonScanFiles>>,
        indexes: ReplayingRegion<IndexKey, SharedPublished<ModuleMutationIndex>>,
        ; test_only {
            pub(super) file_fills: std::sync::atomic::AtomicUsize,
            pub(super) index_fills: std::sync::atomic::AtomicUsize
        }
    }
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub(super) struct RefusalKey {
    scope: MutationScopeKey,
    module: Box<str>,
    member: Box<str>,
    max_nodes: usize,
}

impl RetainedBytes for RefusalKey {
    fn retained_bytes(&self) -> usize {
        self.scope.retained_bytes()
            + self.module.retained_bytes()
            + self.member.retained_bytes()
            + std::mem::size_of::<usize>()
    }
}

pub(super) struct Refusal(pub QueryReadIncomplete);
impl RetainedBytes for Refusal {
    fn retained_bytes(&self) -> usize {
        cause_bytes(&self.0)
    }
}

fn indexed_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    python: &PythonAnalyzer,
    memo: &PythonMutationRequestMemo,
    module: &str,
    member: &str,
    max_nodes: usize,
    keep_going: &dyn Fn() -> bool,
) -> Option<bool> {
    let generation = analyzer.project().analysis_generation();
    let key = MutationKey {
        scope: analyzer.workspace_scope_read_key(&[Language::Python]),
        epoch: python.input_epoch(),
        generation,
    };
    // The request's own token can differ from the caller's, and the fill
    // outlives the caller's question, so it observes both.
    let request_cancelled = || {
        python
            .inner
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled())
    };
    let stopped = || !keep_going() || request_cancelled();
    let cancellation = python.inner.active_query_cancellation().unwrap_or_default();
    // A fill or an answer that stopped is not kept. The caller's own stop is
    // silent, like the scan's; the request's is recorded so the request
    // reports it, and no answer is certified.
    let abandoned = || {
        if request_cancelled() {
            analyzer.record_query_incomplete(QueryReadIncomplete::Cancelled);
        }
    };
    let request_scope = MutationScopeKey::new(analyzer, key.scope.clone(), key.epoch, generation);
    let refusal_key = RefusalKey {
        scope: request_scope.for_epoch(),
        module: module.into(),
        member: member.into(),
        max_nodes,
    };
    let bundle = python.memos();
    let blocked = brokk_bifrost_core::analyzer::project_reads::project_read_memo_replay_blocked();
    if stopped() {
        abandoned();
        return None;
    }
    if !blocked
        && let Some(hit) = bundle.module_mutation_refusals.get(&refusal_key)
        && request_scope.is_current(analyzer, python.input_epoch())
    {
        if stopped() {
            abandoned();
            return None;
        }
        hit.replay();
        if stopped() {
            abandoned();
            return None;
        }
        analyzer.record_query_incomplete(hit.value.0.clone());
        return None;
    }
    let budget = python.inner.analyzer_store().retention_budget();
    let index = published(
        analyzer,
        &memo.indexes,
        IndexKey {
            key: key.clone(),
            module: module.into(),
            max_nodes,
        },
        generation,
        &cancellation,
        &stopped,
        budget,
        |_| true,
        || {
            #[cfg(test)]
            memo.index_fills
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let files = published(
                analyzer,
                &memo.files,
                key,
                generation,
                &cancellation,
                &stopped,
                budget,
                |_| true,
                || {
                    #[cfg(test)]
                    memo.file_fills
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    scan_files(analyzer, &stopped)
                },
            )?;
            let inventory_kept = matches!(files, BudgetedValue::Retained(_)) && files.is_complete();
            index_module(
                analyzer,
                &files.value,
                inventory_kept,
                module,
                max_nodes,
                &stopped,
            )
        },
    )
    .or_else(|| {
        abandoned();
        None
    })?;
    // The scan polls before its first file and after its last, so a cancelled
    // caller gets no answer even from a finished pass, and neither does a
    // request that was cancelled since the pass was kept.
    if stopped() {
        abandoned();
        return None;
    }
    // An edit since the key was built moved the inputs this answer was built
    // from: fail closed rather than certify the old generation's answer.
    if analyzer.project().analysis_generation() != generation {
        join_execution_dependence(analyzer);
        return None;
    }
    if !blocked
        && matches!(index, BudgetedValue::Retained(_))
        && index.is_complete()
        && !index.value.named.contains(member)
        && request_scope.is_current(analyzer, python.input_epoch())
        && let IndexStop::Malformed(cause) | IndexStop::NodeBudget(cause) = &index.value.stop
        && !stopped()
    {
        bundle
            .module_mutation_refusals
            .insert(refusal_key.clone(), index.project(Refusal(cause.clone())));
        if stopped() {
            bundle.module_mutation_refusals.invalidate(&refusal_key);
            abandoned();
            return None;
        }
    }
    let index = &index.value;
    if index.named.contains(member) {
        return Some(false);
    }
    match &index.stop {
        IndexStop::Finished => Some(true),
        IndexStop::Escape => Some(false),
        IndexStop::Malformed(cause) | IndexStop::NodeBudget(cause) => {
            analyzer.record_query_incomplete(cause.clone());
            None
        }
        IndexStop::Unavailable(cause) => {
            if let Some(cause) = cause {
                analyzer.record_query_incomplete(cause.clone());
            }
            None
        }
    }
}

/// `None` when the request was cancelled mid-fill.
fn scan_files(
    analyzer: &dyn IAnalyzer,
    stopped: &dyn Fn() -> bool,
) -> Option<Fill<PythonScanFiles>> {
    let project = analyzer.project();
    let files = match list_python_files(project) {
        Ok(files) => files,
        // The listing failed for this question; the next one lists again.
        Err(cause) => {
            return Some(Fill {
                value: PythonScanFiles { files: Err(cause) },
                reusable: false,
            });
        }
    };
    let mut named = Vec::with_capacity(files.len());
    for file in files {
        if stopped() {
            return None;
        }
        let module = brokk_bifrost_python::declarations::python_module_name(project, &file);
        named.push((file, module));
    }
    // A test stands in for the unattributed read a transient manifest read
    // publishes, which no test project can produce: the module names it left
    // path-derived make the inventory unreplayable.
    #[cfg(test)]
    let reusable = !UNREUSABLE_INVENTORY.get();
    #[cfg(not(test))]
    let reusable = true;
    Some(Fill {
        value: PythonScanFiles { files: Ok(named) },
        reusable,
    })
}

#[cfg(test)]
thread_local! {
    static UNREUSABLE_INVENTORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn index_module(
    analyzer: &dyn IAnalyzer,
    scan: &PythonScanFiles,
    inventory_kept: bool,
    module: &str,
    max_nodes: usize,
    stopped: &dyn Fn() -> bool,
) -> Option<Fill<ModuleMutationIndex>> {
    let mut index = ModuleMutationIndex {
        named: HashSet::default(),
        stop: IndexStop::Finished,
    };
    let files = match &scan.files {
        Ok(files) => files,
        Err(cause) => {
            index.stop = IndexStop::Unavailable(Some(cause.clone()));
            return Some(Fill {
                value: index,
                reusable: false,
            });
        }
    };
    let project = analyzer.project();
    let mut parser = python_parser();
    let reusable = walk_files(files, stopped, |(file, source_module)| {
        let (snapshot, tree) = match load_file(project, &mut parser, file) {
            Ok(loaded) => loaded,
            Err(unreadable) => {
                index.stop = if unreadable.malformed {
                    IndexStop::Malformed(unreadable.cause.expect("malformed source has a cause"))
                } else {
                    IndexStop::Unavailable(unreadable.cause)
                };
                return std::ops::ControlFlow::Break(inventory_kept && !unreadable.transient);
            }
        };
        let facts = brokk_bifrost_python::runtime_values::python_module_mutation_facts(
            tree.root_node(),
            snapshot.source(),
            source_module,
            module,
            max_nodes,
        );
        index.named.extend(facts.named);
        match facts.end {
            None => std::ops::ControlFlow::Continue(()),
            Some(PythonModuleMemberMutation::Budget) => {
                index.stop = IndexStop::NodeBudget(node_budget_gap(file));
                std::ops::ControlFlow::Break(inventory_kept)
            }
            Some(PythonModuleMemberMutation::Escape(_) | PythonModuleMemberMutation::Write(_)) => {
                index.stop = IndexStop::Escape;
                std::ops::ControlFlow::Break(inventory_kept)
            }
        }
    })?
    .unwrap_or(inventory_kept);
    Some(Fill {
        value: index,
        reusable,
    })
}

#[cfg(test)]
mod tests;
