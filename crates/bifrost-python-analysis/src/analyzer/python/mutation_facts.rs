//! Precise workspace-wide Python member replacement questions.
use super::PythonAnalyzer;
use super::adapter;
use brokk_bifrost_analysis::analyzer::i_analyzer::{QueryReadReceipt, join_execution_dependence};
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
use brokk_bifrost_core::domain_memo::ReplayingRegion;
use brokk_bifrost_core::retention_budget::{
    Accounted, BudgetedValue, RetainedBytes, RetentionBudget, SelfCharged,
};
use brokk_bifrost_python::runtime_values::{
    PythonModuleMemberMutation, PythonModuleMutationReach, python_module_mutation_facts,
    python_module_mutation_facts_with_reach,
};
use std::collections::HashMap;
use std::sync::Arc;

/// What one naming step decided, before any consumer reports it.
enum NamingOutcome {
    /// The selected revision spells this module.
    Selected(String),
    /// The selected revision cannot spell this module: a deterministic state
    /// that no reader reports.
    Unknown,
    /// An evidence read failed. The typed error decides the cause this step
    /// adds when no reader reported the failure.
    Failed(std::io::Error),
    /// Nothing was proved and nothing failed: no Python analyzer, no selected
    /// Python snapshot, or a packaging root the generation holds unavailable.
    Silent,
}

// Computes only from the generation's selected inputs, without attribution.
fn resolve_module_name(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> NamingOutcome {
    use brokk_bifrost_python::declarations::{
        PythonImportRootOutcome, PythonImportRootUnknownCause,
    };
    let Some(python) = resolve_analyzer::<PythonAnalyzer>(analyzer) else {
        return NamingOutcome::Silent;
    };
    let snapshots = python.inner.selected_workspace_snapshots();
    if snapshots.get(Language::Python.config_label()).is_none() {
        return NamingOutcome::Silent;
    }
    let project = python.inner.adapter().project();
    // The declaration adapter answers from a pinned selected read; this
    // resolver holds none, so it passes the same two evidence reads without a
    // connection. One shared reader decides what a failed read means: a store
    // error or a cancellation is operational, never an ordinary unavailable
    // marker that could still select a name.
    let path_kind = |path: &std::path::Path| {
        #[cfg(test)]
        if let Some(error) = injected_evidence_failure(file, path) {
            return Err(error);
        }
        #[cfg(test)]
        {
            note_selected_status_read(path);
            if let Some(kind) = injected_path_kind(file, path) {
                return Ok(kind);
            }
        }
        use brokk_bifrost_core::analyzer::configuration::SelectedCoordinateStatus;
        project
            .selected_configuration_coordinate_status(path)
            .map(|status| status.map(SelectedCoordinateStatus::path_kind))
    };
    let bytes = |path: &std::path::Path| {
        #[cfg(test)]
        if let Some(error) = injected_evidence_failure(file, path) {
            return Err(error);
        }
        #[cfg(test)]
        note_selected_byte_read(path);
        project.selected_configuration_bytes(path)
    };
    let inputs = adapter::PythonImportRootInputs {
        path_kind: &path_kind,
        bytes: &bytes,
        error: Default::default(),
    };
    let outcome = adapter::python_import_root_outcome(file, &inputs);
    #[cfg(test)]
    if uncertified_naming(file) {
        analyzer.record_unattributed_read();
    }
    match outcome {
        Err(error) => NamingOutcome::Failed(error),
        Ok(PythonImportRootOutcome::Selected(selection)) => NamingOutcome::Selected(
            brokk_bifrost_python::declarations::python_module_components_from_root(
                file,
                &selection.canonical,
            )
            .join("."),
        ),
        Ok(PythonImportRootOutcome::Unknown(unknown))
            if unknown.cause == PythonImportRootUnknownCause::Unavailable =>
        {
            NamingOutcome::Silent
        }
        Ok(PythonImportRootOutcome::Unknown(_)) => NamingOutcome::Unknown,
    }
}

/// One captured naming step: what it decided, the receipt it raised, and a
/// cause of its own only when that receipt reports none.
///
/// A failure has one reporter: the reader where it happened. The step's
/// receipt owns every replay effect, and this step adds a cause only for a stop
/// no reader reported.
struct NamingStep {
    outcome: NamingOutcome,
    receipt: QueryReadReceipt,
    cause: Option<QueryReadIncomplete>,
}

fn naming_step(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> NamingStep {
    let (outcome, receipt) =
        QueryReadReceipt::capture_deferred(analyzer, || resolve_module_name(analyzer, file));
    let cause = receipt
        .incomplete_reasons()
        .is_empty()
        .then(|| own_naming_cause(file, &outcome))
        .flatten();
    NamingStep {
        outcome,
        receipt,
        cause,
    }
}

/// The cause this step reports when no reader did.
///
/// An unprovable packaging root is what the declaration side withholds as a
/// declaration-inventory gap (`TreeSitterAnalyzerCore::observe_withheld_
/// declaration_identities`), so the scan reports the same variant for the same
/// state. An operational failure keeps its typed error: a cancelled store read
/// is a cancellation, never a store outage.
fn own_naming_cause(file: &ProjectFile, outcome: &NamingOutcome) -> Option<QueryReadIncomplete> {
    let withheld = || brokk_bifrost_analysis::analyzer::i_analyzer::declaration_inventory_gap(file);
    match outcome {
        NamingOutcome::Selected(_) => None,
        NamingOutcome::Unknown => Some(QueryReadIncomplete::StructureUnavailable(file.clone())),
        NamingOutcome::Silent => Some(withheld()),
        NamingOutcome::Failed(error) => Some(
            match error
                .get_ref()
                .and_then(|source| source.downcast_ref::<StoreError>())
            {
                Some(error) if error.is_cancelled() => QueryReadIncomplete::Cancelled,
                Some(error) => QueryReadIncomplete::StoreFailure(error.clone()),
                // No store error to keep and no reader reported this read: the
                // selected input is unavailable, not the store.
                None => withheld(),
            },
        ),
    }
}

impl NamingStep {
    /// Whether this step's capture may be reused as a closed component.
    fn clean(&self) -> bool {
        self.receipt.reusable_closed_component()
    }

    /// Replay this step's own evidence into the caller and record the cause no
    /// reader reported.
    fn report(&self, analyzer: &dyn IAnalyzer) {
        self.receipt.replay(analyzer);
        if let Some(cause) = &self.cause {
            analyzer.record_query_incomplete(cause.clone());
        }
    }

    /// The spelled name, replaying an unclean step's evidence into the caller.
    fn selected(self, analyzer: &dyn IAnalyzer) -> String {
        if !self.clean() {
            self.receipt.replay(analyzer);
        }
        match self.outcome {
            NamingOutcome::Selected(name) => name,
            _ => unreachable!("a selected naming step spells its module"),
        }
    }
}

/// A test stands in for a selected revision whose naming evidence read fails
/// for one coordinate of one file: no test project fails a configuration read
/// that way. The error carries a store error, so the shared reader records it
/// as an operational failure instead of an ordinary unavailable marker.
///
/// `Store` and `Cancelled` record what the real reader records, through the
/// same functions; `Silent` records nothing, so the consumer's fallback is the
/// only reporter.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InjectedEvidenceFailure {
    Store,
    Cancelled,
    Silent,
}

#[cfg(test)]
thread_local! {
    /// The file whose naming fails, the evidence coordinate whose read fails,
    /// and how it fails.
    static NAMING_EVIDENCE_FAILURE: std::cell::RefCell<
        Option<(std::path::PathBuf, std::path::PathBuf, InjectedEvidenceFailure)>,
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// A test stands in for one file whose source read succeeds but cannot be
    /// certified: its capture carries an unattributed read.
    static UNCERTIFIED_SOURCE_READ: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
    /// A test stands in for one file whose name is spelled but cannot be
    /// certified: its capture carries an unattributed read.
    static UNCERTIFIED_NAMING: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn uncertified_source_read(file: &ProjectFile) -> bool {
    UNCERTIFIED_SOURCE_READ.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|path| path == file.rel_path())
    })
}

#[cfg(test)]
fn uncertified_naming(file: &ProjectFile) -> bool {
    UNCERTIFIED_NAMING.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|path| path == file.rel_path())
    })
}

#[cfg(test)]
thread_local! {
    /// A test stands in for the kind a store-backed generation's selected
    /// evidence decides for one coordinate of one file, and counts what the
    /// scan asks of each coordinate it names.
    static SELECTED_PATH_KIND: std::cell::RefCell<
        Option<(
            std::path::PathBuf,
            std::path::PathBuf,
            Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>,
        )>,
    > = const { std::cell::RefCell::new(None) };
    static SELECTED_STATUS_READS: std::cell::RefCell<Vec<std::path::PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static SELECTED_BYTE_READS: std::cell::RefCell<Vec<std::path::PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The kind the seam decides for one coordinate of one file, or `None` for a
/// coordinate the seam leaves to its bytes.
#[cfg(test)]
fn injected_path_kind(
    file: &ProjectFile,
    path: &std::path::Path,
) -> Option<Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>> {
    SELECTED_PATH_KIND.with(|slot| {
        slot.borrow().as_ref().and_then(|(named, evidence, kind)| {
            (named == file.rel_path() && evidence == path).then_some(*kind)
        })
    })
}

#[cfg(test)]
fn note_selected_status_read(path: &std::path::Path) {
    SELECTED_STATUS_READS.with(|reads| reads.borrow_mut().push(path.to_path_buf()));
}

#[cfg(test)]
fn note_selected_byte_read(path: &std::path::Path) {
    SELECTED_BYTE_READS.with(|reads| reads.borrow_mut().push(path.to_path_buf()));
}

/// Arm the selected-evidence seam for one coordinate of one file: `Some(kind)`
/// decides it, `None` leaves it to its bytes. Every read counted so far is
/// forgotten.
#[cfg(test)]
fn arm_selected_path_kind(
    file: &str,
    evidence: &str,
    kind: Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>,
) {
    SELECTED_PATH_KIND.with(|slot| {
        *slot.borrow_mut() = Some((file.into(), evidence.into(), kind));
    });
    SELECTED_STATUS_READS.with(|reads| reads.borrow_mut().clear());
    SELECTED_BYTE_READS.with(|reads| reads.borrow_mut().clear());
}

/// Leave every coordinate to the project, and forget every read counted so far.
#[cfg(test)]
fn disarm_selected_path_kind() {
    SELECTED_PATH_KIND.with(|slot| *slot.borrow_mut() = None);
    SELECTED_STATUS_READS.with(|reads| reads.borrow_mut().clear());
    SELECTED_BYTE_READS.with(|reads| reads.borrow_mut().clear());
}

/// The status reads and the byte reads one question made of selected evidence.
#[cfg(test)]
fn selected_evidence_reads() -> (Vec<std::path::PathBuf>, Vec<std::path::PathBuf>) {
    (
        SELECTED_STATUS_READS.with(|reads| reads.borrow().clone()),
        SELECTED_BYTE_READS.with(|reads| reads.borrow().clone()),
    )
}

#[cfg(test)]
fn injected_evidence_failure(file: &ProjectFile, path: &std::path::Path) -> Option<std::io::Error> {
    use brokk_bifrost_analysis::analyzer::i_analyzer::{
        record_current_query_incomplete, record_request_row_read_cancelled,
    };
    use brokk_bifrost_core::analyzer::store_error::StoreError;
    NAMING_EVIDENCE_FAILURE.with(|slot| {
        slot.borrow().as_ref().and_then(|(named, evidence, kind)| {
            (named == file.rel_path() && evidence == path).then(|| {
                if matches!(kind, InjectedEvidenceFailure::Silent) {
                    return std::io::Error::other(StoreError::new(
                        "injected silent selected configuration read failure",
                    ));
                }
                let error = match kind {
                    InjectedEvidenceFailure::Store => {
                        StoreError::new("injected selected configuration read failure")
                    }
                    _ => StoreError::cancelled("injected selected configuration read cancellation"),
                };
                // The reader where the failure happened is its reporter, and
                // records it exactly as `selected_read_failure` does.
                brokk_bifrost_core::analyzer::configuration::observe_selected_store_failure(&error);
                if matches!(kind, InjectedEvidenceFailure::Cancelled) {
                    record_request_row_read_cancelled();
                } else {
                    record_current_query_incomplete(QueryReadIncomplete::StoreFailure(
                        error.clone(),
                    ));
                }
                std::io::Error::other(error)
            })
        })
    })
}

fn module_name_digest(name: &str) -> StableDigest {
    StableDigest::sha256(
        [
            b"bifrost:python-selected-module-name:v1\0".as_slice(),
            name.as_bytes(),
        ]
        .concat(),
    )
}

fn selected_file(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> bool {
    file.language() == Language::Python
        && resolve_analyzer::<PythonAnalyzer>(analyzer).is_some_and(|python| {
            matches!(
                python.inner.selected_source_membership(file),
                brokk_bifrost_core::analyzer::project::SelectedSourceMembership::Selected(_)
            )
        })
}

pub(super) fn selected_module_name(analyzer: &dyn IAnalyzer, file: &ProjectFile) -> Option<String> {
    let path = brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::try_from_path(
        file.rel_path(),
    )
    .ok();
    if path.is_none() || !selected_file(analyzer, file) {
        // A file the selected generation does not contain is a deterministic
        // state, not an operational failure: report it as one.
        analyzer.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(file.clone()));
        return None;
    }
    let step = naming_step(analyzer, file);
    if !matches!(step.outcome, NamingOutcome::Selected(_)) {
        step.report(analyzer);
        return None;
    }
    // Only a clean closed component certifies a spelling Fact. An unclean
    // spelling still serves this caller; only its reuse is withheld, and its
    // evidence reaches the caller.
    let clean = step.clean();
    let name = step.selected(analyzer);
    if clean {
        record_workspace_authority_read(
            analyzer,
            WorkspaceFactFamily::PythonModuleSpellings,
            AuthorityInputs::Fact {
                language: Language::Python,
                subject: FactSubject::File {
                    rel_path: path.expect("checked path").as_str().into(),
                },
                answer: module_name_digest(&name),
            },
        );
    }
    Some(name)
}

pub(super) fn selected_module_name_answer(
    analyzer: &dyn IAnalyzer,
    rel_path: &str,
) -> Option<StableDigest> {
    let path =
        brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new(rel_path).ok()?;
    if path.as_str() != rel_path {
        return None;
    }
    let file = ProjectFile::new(analyzer.project().root(), path.as_path());
    if !selected_file(analyzer, &file) {
        return None;
    }
    // The verifier arm records nothing: a digest only for a clean spelling.
    let step = naming_step(analyzer, &file);
    match (&step.outcome, step.clean()) {
        (NamingOutcome::Selected(name), true) => Some(module_name_digest(name)),
        _ => None,
    }
}

/// Why a module name could not be spelled, for a consumer that withholds a
/// deterministic unknown spelling silently instead of reporting it.
pub(super) enum NamingStop {
    /// The selected revision cannot spell this module: a deterministic state.
    Unknown,
    /// The evidence was unavailable: an operational failure this step already
    /// reported, so the consumer adds nothing.
    Unavailable,
}

/// The module name, or why the selected revision could not spell it.
pub(super) fn survey_module_name(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
) -> Result<String, NamingStop> {
    let step = naming_step(analyzer, file);
    if matches!(step.outcome, NamingOutcome::Selected(_)) {
        return Ok(step.selected(analyzer));
    }
    // A deterministic unknown spelling is withheld silently, as it always has:
    // no cause and no evidence reaches the survey.
    if matches!(step.outcome, NamingOutcome::Unknown) {
        return Err(NamingStop::Unknown);
    }
    step.report(analyzer);
    Err(NamingStop::Unavailable)
}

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

/// One question's stop rule: the active request's own cancellation token and
/// the caller's `keep_going`.
///
/// Every route asks this one rule, so a stopped question has no answer on any
/// of them. `keep_going` is a free yes/no stop check that never charges work:
/// the scan bounds its own work by the selected inventory and `max_nodes`, so
/// a caller must not spend its own budget here. The request is tested first,
/// so a cancelled question spends nothing at all.
struct QuestionStop<'a> {
    token: Option<brokk_bifrost_core::cancellation::CancellationToken>,
    keep_going: &'a dyn Fn() -> bool,
}

impl<'a> QuestionStop<'a> {
    fn new(analyzer: &dyn IAnalyzer, keep_going: &'a dyn Fn() -> bool) -> Self {
        Self {
            token: analyzer.active_query_cancellation(),
            keep_going,
        }
    }

    fn request_cancelled(&self) -> bool {
        self.token
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
    }

    fn stopped(&self) -> bool {
        self.request_cancelled() || !(self.keep_going)()
    }

    /// The token a published fill waits on; a question outside a request
    /// waits on a token that never cancels.
    fn wait_token(&self) -> brokk_bifrost_core::cancellation::CancellationToken {
        self.token.clone().unwrap_or_default()
    }
}

/// One capture of one whole scan, and the single decision about whether its
/// answer may be reused.
///
/// A scan's answer is a function of the generation, so whether it may be
/// reused is decided once, from one capture of the whole scan. Nothing makes
/// an answer durable unless that capture is a clean closed component and the
/// scan answered. An unclean but complete scan still answers the caller: only
/// its reuse is withheld, and its full receipt is replayed into the caller.
/// `None` never proves anything.
///
/// The owner also owns the question's stop rule: it polls before the scan
/// starts, the walks poll between files, and it polls once at exit. A stopped
/// question has no answer at all, and one exit reports it.
struct ScanCapture {
    answer: Option<bool>,
    receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    /// The owner's own cause, recorded only when no reader reported the stop.
    cause: Option<QueryReadIncomplete>,
}

impl ScanCapture {
    fn new(
        analyzer: &dyn IAnalyzer,
        keep_going: &dyn Fn() -> bool,
        scan: impl FnOnce(&QuestionStop<'_>) -> Option<bool>,
    ) -> Self {
        let stop = QuestionStop::new(analyzer, keep_going);
        let generation = analyzer.project().analysis_generation();
        // The capture is opened even when no outer ledger is active, so the
        // decision never depends on who asks.
        let (answer, receipt) =
            brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
                analyzer,
                || {
                    // Before any inventory, scope key or memo work.
                    if stop.stopped() {
                        return None;
                    }
                    let answer = scan(&stop);
                    // A stopped question has no answer, not even from a
                    // finished pass or an early witness.
                    if stop.stopped() {
                        return None;
                    }
                    answer
                },
            );
        let receipt_cancelled = receipt
            .incomplete_reasons()
            .iter()
            .any(QueryReadIncomplete::belongs_to_leader_request);
        // One terminal reading of the request's token decides both the answer
        // and the cause, so a cancellation between two readings can never
        // leave an answer with a cancellation cause.
        let request_cancelled = stop.request_cancelled();
        // An edit during the scan moved the inputs this answer was built
        // from: fail closed rather than certify the old generation's answer.
        let moved = analyzer.project().analysis_generation() != generation;
        if moved {
            join_execution_dependence(analyzer);
        }
        Self {
            answer: if request_cancelled || receipt_cancelled || moved {
                None
            } else {
                answer
            },
            receipt,
            // One reporter per exit: the request's token stopped this
            // question and no reader reported that cancellation itself.
            cause: (request_cancelled && !receipt_cancelled)
                .then_some(QueryReadIncomplete::Cancelled),
        }
    }

    fn certified(&self) -> bool {
        self.answer.is_some() && self.receipt.reusable_closed_component()
    }

    /// The producer arm. A certified scan records only `record`'s answer Fact
    /// keys, never its implementation keys; an uncertified one replays its
    /// whole receipt into the caller and then records the cause no reader
    /// reported.
    fn answered(self, analyzer: &dyn IAnalyzer, record: impl FnOnce(bool)) -> Option<bool> {
        if self.certified() {
            record(self.answer.expect("a certified scan answered"));
            self.answer
        } else {
            self.receipt.replay(analyzer);
            if let Some(cause) = &self.cause {
                analyzer.record_query_incomplete(cause.clone());
            }
            self.answer
        }
    }

    /// The verifier arm: an answer only for a certified scan, recording
    /// nothing at all.
    fn verified(self) -> Option<bool> {
        self.certified().then_some(self.answer).flatten()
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
    record_module_answer(analyzer, module, member, keep_going, |stop| {
        scan_module_member_mutation_free(analyzer, module, member, max_nodes, stop)
    })
}

/// The producer arm for one module question: the whole scan under one capture,
/// and its Fact key only when that capture certifies the answer.
fn record_module_answer(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    keep_going: &dyn Fn() -> bool,
    scan: impl FnOnce(&QuestionStop<'_>) -> Option<bool>,
) -> Option<bool> {
    ScanCapture::new(analyzer, keep_going, scan).answered(analyzer, |answer| {
        record_workspace_authority_read(
            analyzer,
            WorkspaceFactFamily::PythonModuleMemberMutation,
            module_inputs(module, member, answer),
        );
    })
}

/// The verifier arm for one module question: a digest only for a certified
/// scan, recording nothing.
pub(super) fn verified_module_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    max_nodes: usize,
) -> Option<bool> {
    ScanCapture::new(analyzer, &|| true, |stop| {
        scan_module_member_mutation_free(analyzer, module, member, max_nodes, stop)
    })
    .verified()
}

/// The scan alone, with no reuse decision of its own.
fn scan_module_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    max_nodes: usize,
    stop: &QuestionStop<'_>,
) -> Option<bool> {
    // The gate decides whether this question may reach a memo at all, and the
    // request supplies the index memo only inside a query scope. Without
    // either, the question scans for itself.
    let indexed = resolve_analyzer::<PythonAnalyzer>(analyzer).and_then(|python| {
        let memos = permitted_mutation_memos(python)?;
        let request = memos.request(python)?;
        Some((python, memos, request))
    });
    match indexed {
        Some((python, memos, request)) => indexed_member_mutation_free(
            analyzer, python, &memos, &request, module, member, max_nodes, stop,
        ),
        None => direct_member_mutation_free(analyzer, module, member, max_nodes, stop),
    }
}

/// One scan of the workspace for one (module, member) pair.
fn direct_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    module: &str,
    member: &str,
    max_nodes: usize,
    stop: &QuestionStop<'_>,
) -> Option<bool> {
    let naming_stopped = std::cell::Cell::new(false);
    scan_sources(
        analyzer,
        stop,
        |file, root, source| {
            let step = naming_step(analyzer, file);
            if !matches!(step.outcome, NamingOutcome::Selected(_)) {
                step.report(analyzer);
                naming_stopped.set(true);
                return None;
            }
            let source_module = step.selected(analyzer);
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
        },
        &naming_stopped,
    )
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
    let failed_group = std::cell::Cell::new(None);
    ScanCapture::new(analyzer, &|| true, |stop| {
        scan_class_groups(analyzer, groups, member, &failed_group, stop)
    })
    .answered(analyzer, |answer| {
        // The sufficient group certificates of a certified scan, as before:
        // every group on a clean pass, and the witnessed group otherwise.
        for (index, group) in groups.iter().enumerate() {
            if answer || Some(index) == failed_group.get() {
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
    })
}

/// The verifier arm for one class question: a digest only for a certified
/// scan, recording nothing.
pub(super) fn verified_class_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    names: &[Box<str>],
    member: &str,
) -> Option<bool> {
    let identities = names.iter().map(AsRef::as_ref).collect::<Vec<_>>();
    ScanCapture::new(analyzer, &|| true, |stop| {
        scan_class_groups(
            analyzer,
            &[identities],
            member,
            &std::cell::Cell::new(None),
            stop,
        )
    })
    .verified()
}

/// The scan alone, with no reuse decision of its own. `failed_group` records
/// the group a replacement witness proved.
fn scan_class_groups(
    analyzer: &dyn IAnalyzer,
    groups: &[Vec<&str>],
    member: &str,
    failed_group: &std::cell::Cell<Option<usize>>,
    stop: &QuestionStop<'_>,
) -> Option<bool> {
    scan_sources(
        analyzer,
        stop,
        |_, root, source| {
            let mut finished = true;
            for (index, identities) in groups.iter().enumerate() {
                match witness_verdict(
                    brokk_bifrost_python::runtime_values::python_external_class_member_mutation(
                        root, source, identities, member, 65_536,
                    ),
                ) {
                    Some(true) => {}
                    Some(false) => {
                        failed_group.set(Some(index));
                        return Some(false);
                    }
                    None => finished = false,
                }
            }
            finished.then_some(true)
        },
        &std::cell::Cell::new(false),
    )
}

/// Both questions use the same parser-owned, bounded syntax interpretation.
///
/// `unmodified` returns `Some(true)` for a clean file, `Some(false)` for a
/// replacement witness and `None` when its bounded walk stopped. The scan ends
/// at the first witness. It ends with `None`, and an incomplete-read cause on
/// the analyzer, at the first file whose inventory, source, parse or walk is
/// unavailable before any witness. It ends with `None` and no cause when the
/// question stops it: the owner owns that rule and reports the request's
/// cancellation.
fn scan_sources(
    analyzer: &dyn IAnalyzer,
    stop: &QuestionStop<'_>,
    mut unmodified: impl FnMut(&ProjectFile, tree_sitter::Node<'_>, &str) -> Option<bool>,
    naming_stopped: &std::cell::Cell<bool>,
) -> Option<bool> {
    // The answers are keyed by the analyzed Python source scope, so they read
    // exactly those files. A bifrostignored tree, such as an installed runtime
    // environment, is outside that scope: its code is what the selected models
    // describe, and its edits would not invalidate these answers (#12429).
    // The inventory is its own reporter: it records its cause and its
    // unattributed read where it fails, so this scan adds nothing.
    let files = list_python_files(analyzer)?.files;
    let mut parser = python_parser();
    let stopped = || stop.stopped();
    let result = walk_files(&files, &stopped, |file| {
        #[cfg(test)]
        walk_position(file, CancelWhen::Before);
        // This route owns every file it reaches, so it replays the source
        // read's evidence as soon as it has it.
        let loaded = match load_file(analyzer, &mut parser, file) {
            Ok(loaded) => {
                if let Some(receipt) = &loaded.receipt {
                    receipt.replay(analyzer);
                }
                loaded
            }
            Err(unreadable) => {
                if let Some(receipt) = &unreadable.receipt {
                    receipt.replay(analyzer);
                }
                if let Some(cause) = unreadable.cause {
                    analyzer.record_query_incomplete(cause);
                }
                return std::ops::ControlFlow::Break(None);
            }
        };
        let verdict = unmodified(file, loaded.tree.root_node(), loaded.snapshot.source());
        #[cfg(test)]
        walk_position(file, CancelWhen::After);
        match verdict {
            Some(true) => std::ops::ControlFlow::Continue(()),
            Some(false) => std::ops::ControlFlow::Break(Some(false)),
            None => {
                // A stop is not this file's node budget: the question's own
                // rule reports it.
                if !stopped() && !naming_stopped.get() {
                    analyzer.record_query_incomplete(node_budget_gap(file));
                }
                std::ops::ControlFlow::Break(None)
            }
        }
    })?;
    // Every file was read and none decided: the pass finished. Whether a
    // stopped question may keep that answer is the owner's decision, at its
    // exit poll.
    match result {
        Some(answer) => answer,
        None => Some(true),
    }
}

fn python_parser() -> tree_sitter::Parser {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Python grammar is compatible with the parser");
    parser
}

#[cfg(test)]
type ScanRefusal = (std::path::PathBuf, fn(&std::path::Path) -> std::io::Error);

#[cfg(test)]
thread_local! {
    static SCAN_REFUSAL: std::cell::RefCell<Option<ScanRefusal>> = const { std::cell::RefCell::new(None) };
    /// A source read that failed and recorded nothing, so the scan's own
    /// fallback is the only reporter of that failure.
    static SCAN_REFUSAL_SILENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Every file a scan or an index walk read, in order.
    static LOADED_FILES: std::cell::RefCell<Vec<std::path::PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
    static SCAN_LISTING_UNAVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A test stands in for a selected generation whose source inventory cannot
    /// be certified while the request itself is unblocked.
    static UNCERTIFIED_INVENTORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Python certifies its selected source scope instead of recording project reads.
/// The inventory's own certificate decides whether a fill built on it may be
/// kept: an inventory whose reads could not be certified is never reusable.
fn list_python_files(
    analyzer: &dyn IAnalyzer,
) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::SelectedGenerationInventory> {
    #[cfg(test)]
    if SCAN_LISTING_UNAVAILABLE.get() {
        // The real owner records its own cause and an unattributed read where
        // it fails; this seam records the same.
        analyzer.record_unattributed_read();
        analyzer.record_query_incomplete(QueryReadIncomplete::SemanticEvidenceUnavailable(
            "selected generation source inventory unavailable".into(),
        ));
        return None;
    }
    #[cfg(test)]
    if UNCERTIFIED_INVENTORY.get() {
        // The real owner replays the reads of an inventory it cannot certify,
        // records one unattributed read for it, and reports the listing as not
        // reusable. This seam records the same for an unblocked request, whose
        // memos are reachable.
        let mut inventory =
            brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory(
                analyzer,
                &[Language::Python],
            )?;
        inventory.reusable = false;
        analyzer.record_unattributed_read();
        return Some(inventory);
    }
    // The enclosing scan's single capture decides whether this scan may be
    // reused: a certified inventory records its own certificate there, and one
    // whose reads could not be certified replays them, with its unattributed
    // read, into that same capture.
    brokk_bifrost_analysis::analyzer::i_analyzer::selected_generation_inventory(
        analyzer,
        &[Language::Python],
    )
}

/// A test stands in for a request whose token flips while the walk is at one
/// file. The walks decide nothing about a stopped question; the owner does.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CancelWhen {
    /// Before the walk reads this file.
    Before,
    /// After the walk read this file.
    After,
}

#[cfg(test)]
thread_local! {
    static CANCEL_AT_FILE: std::cell::RefCell<
        Option<(
            std::path::PathBuf,
            CancelWhen,
            brokk_bifrost_core::cancellation::CancellationToken,
        )>,
    > = const { std::cell::RefCell::new(None) };
}

/// Cancel the armed request's token when the walk reaches one file.
#[cfg(test)]
fn cancel_request_at(file: &ProjectFile, when: CancelWhen) {
    CANCEL_AT_FILE.with_borrow(|armed| {
        if let Some((path, armed_when, token)) = armed.as_ref()
            && *armed_when == when
            && path == file.rel_path()
        {
            token.cancel();
        }
    });
}

#[cfg(test)]
fn arm_cancel_at_file(
    file: &str,
    when: CancelWhen,
    token: &brokk_bifrost_core::cancellation::CancellationToken,
) {
    CANCEL_AT_FILE.with_borrow_mut(|slot| *slot = Some((file.into(), when, token.clone())));
}

#[cfg(test)]
fn disarm_cancel_at_file() {
    CANCEL_AT_FILE.with_borrow_mut(|slot| *slot = None);
}

#[cfg(test)]
thread_local! {
    static GENERATION_MOVE_AT_FILE: std::cell::RefCell<
        Option<(
            std::path::PathBuf,
            CancelWhen,
            std::sync::Arc<std::sync::atomic::AtomicU64>,
        )>,
    > = const { std::cell::RefCell::new(None) };
}

/// Move the armed generation when the walk reaches one file.
#[cfg(test)]
fn move_generation_at(file: &ProjectFile, when: CancelWhen) {
    GENERATION_MOVE_AT_FILE.with_borrow(|armed| {
        if let Some((path, armed_when, generation)) = armed.as_ref()
            && *armed_when == when
            && path == file.rel_path()
        {
            generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
}

#[cfg(test)]
fn arm_generation_move_at(
    file: &str,
    when: CancelWhen,
    generation: &std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    GENERATION_MOVE_AT_FILE.with_borrow_mut(|slot| {
        *slot = Some((file.into(), when, std::sync::Arc::clone(generation)));
    });
}

#[cfg(test)]
fn disarm_generation_move_at() {
    GENERATION_MOVE_AT_FILE.with_borrow_mut(|slot| *slot = None);
}

/// What a test armed for one walk position does when the walk reaches it.
#[cfg(test)]
fn walk_position(file: &ProjectFile, when: CancelWhen) {
    cancel_request_at(file, when);
    move_generation_at(file, when);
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
    /// The receipt the captured source read raised. Replay belongs to the
    /// caller that reached this file: the per-question scan replays it at once,
    /// and the index keeps it at this walk position.
    receipt: Option<QueryReadReceipt>,
}

/// A file the scan read and parsed.
struct Loaded {
    snapshot: ProjectSourceSnapshot,
    tree: tree_sitter::Tree,
    /// The receipt an unclean but successful read raised, for the caller that
    /// reached this file to replay.
    receipt: Option<QueryReadReceipt>,
}

/// Whether a failed source read is decided by the file's content or path, so
/// it cannot recur: a binary file, a contained-read refusal, a non-regular
/// file. Everything else may recover.
#[cfg(test)]
fn source_failure_is_content(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::InvalidData
        || brokk_bifrost_core::contained_read::refusal(error).is_some()
        || brokk_bifrost_core::contained_read::NonRegularFile::is(error)
}

/// What a real failed generation read records inside its own capture: a
/// content refusal through admission, and any other failure as a store
/// failure. The injected refusal records the same.
#[cfg(test)]
fn record_injected_source_failure(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    error: &std::io::Error,
) {
    if source_failure_is_content(error) {
        analyzer.record_query_incomplete(QueryReadIncomplete::StructureUnavailable(file.clone()));
    } else {
        analyzer.record_query_incomplete(QueryReadIncomplete::StoreFailure(StoreError::new(
            format!("reading source for {file:?}: {error}"),
        )));
    }
}

/// Python suppresses source reads and stops on the first unavailable or malformed file.
///
/// The source read's receipt travels with the result instead of being replayed
/// here: the per-question scan replays it at once, while the index keeps it at
/// this file's walk position, so a later file's failure never taints an answer
/// an earlier file already decided.
fn load_file(
    analyzer: &dyn IAnalyzer,
    parser: &mut tree_sitter::Parser,
    file: &ProjectFile,
) -> Result<Loaded, Box<Unreadable>> {
    #[cfg(test)]
    let refusal = SCAN_REFUSAL.with(|failure| {
        failure
            .borrow()
            .as_ref()
            .and_then(|(path, error)| (path == file.rel_path()).then(|| error(path)))
    });
    #[cfg(test)]
    LOADED_FILES.with_borrow_mut(|files| files.push(file.rel_path().to_path_buf()));
    // The selected view's source, not the physical file: an overlay or a
    // revision image can differ from the bytes on disk.
    let (read, receipt) =
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture_deferred(
            analyzer,
            || {
                #[cfg(test)]
                if let Some(error) = &refusal {
                    if !SCAN_REFUSAL_SILENT.get() {
                        record_injected_source_failure(analyzer, file, error);
                    }
                    return Ok(None);
                }
                let read = analyzer.selected_generation_source(file, None);
                #[cfg(test)]
                if read.is_ok() && uncertified_source_read(file) {
                    analyzer.record_unattributed_read();
                }
                read
            },
        );
    // A clean read records no per-file key: the enclosing fact's verifier
    // recomputes the scan. An unclean read keeps its channels for the caller
    // that reached this file.
    let clean = matches!(read, Ok(Some(_))) && receipt.reusable_closed_component();
    let snapshot = match read {
        Ok(Some((_, snapshot))) => snapshot,
        Ok(None) | Err(_) => {
            // The read is the reporter: whatever it recorded travels in the
            // receipt, and this scan adds a cause only when that receipt
            // reports no stop at all.
            let reported = receipt.incomplete_reasons();
            let cause = reported
                .is_empty()
                .then(|| QueryReadIncomplete::StructureUnavailable(file.clone()));
            // A failure no reader explained may recur, so nothing built on it
            // is kept. A reported content refusal cannot recur.
            let transient = reported.is_empty()
                || reported
                    .iter()
                    .any(QueryReadIncomplete::is_execution_dependent);
            return Err(Box::new(Unreadable {
                cause,
                transient,
                malformed: false,
                receipt: (!clean).then_some(receipt),
            }));
        }
    };
    // Distinguish deterministic malformed trees from parser failure.
    match parser.parse(snapshot.source(), None) {
        Some(tree) if !tree.root_node().has_error() => Ok(Loaded {
            snapshot,
            tree,
            receipt: (!clean).then_some(receipt),
        }),
        tree => Err(Box::new(Unreadable {
            cause: Some(QueryReadIncomplete::StructureUnavailable(file.clone())),
            transient: tree.is_none(),
            malformed: tree.is_some(),
            receipt: (!clean).then_some(receipt),
        })),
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

/// What naming one listed file produced. A capture that is not a clean closed
/// component, and a name that could not be spelled at all, keep the receipt
/// that raised them: the walk replays it exactly when it reaches this file, as
/// the per-question scan records it there, and never when an earlier file
/// already decided the answer.
enum ScanFileName {
    /// A name whose capture was a clean closed component.
    Clean(String),
    /// A name whose capture was not a clean closed component.
    Unclean(
        String,
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    ),
    /// No name at all: the cause this step adds when no reader reported the
    /// stop, and the receipt the readers did raise.
    Unavailable(
        Option<QueryReadIncomplete>,
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    ),
}

impl RetainedBytes for ScanFileName {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + match self {
                Self::Clean(name) | Self::Unclean(name, _) => name.retained_bytes(),
                Self::Unavailable(cause, _) => cause.as_ref().map(cause_bytes).unwrap_or(0),
            }
            + match self {
                Self::Clean(_) => 0,
                Self::Unclean(_, receipt) | Self::Unavailable(_, receipt) => {
                    receipt.conservative_retained_bytes()
                }
            }
    }
}

/// The sorted Python files with their module names, computed once per request
/// because neither depends on the module or the member. Probing a module name
/// opens an `__init__.py` and manifest at every ancestor of the file.
struct NamedScanFile {
    file: ProjectFile,
    name: ScanFileName,
    /// Which modules the file can replace members of, from the first clean walk
    /// that reached its end. It holds its own charge because it is filled after
    /// the scan is charged.
    reach: std::sync::OnceLock<Accounted<PythonModuleMutationReach>>,
}

impl RetainedBytes for NamedScanFile {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.file.retained_bytes() + self.name.retained_bytes()
    }
}

struct PythonScanFiles {
    /// `None` when the inventory was unavailable: it reported itself.
    files: Option<Vec<NamedScanFile>>,
    /// False when any name was not a clean closed component. Such a fill is
    /// never kept, even when the walk stops before the file that raised it.
    names_clean: bool,
}

impl RetainedBytes for PythonScanFiles {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .files
                .iter()
                .flatten()
                .map(RetainedBytes::retained_bytes)
                .sum::<usize>()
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
/// per-member scan never reads them.
///
/// `named` maps each member the walked files write to the length of the
/// evidence prefix up to and including its first writing file, so a question
/// replays only what decided it. A no-writer answer, and the stop itself, need
/// the whole pass and replay all of it. `evidence` is the evidence raised while
/// walking, in walk order: one entry per step whose source or name receipt was
/// not a clean closed component. A clean step adds nothing.
struct ModuleMutationIndex {
    named: HashMap<String, usize>,
    evidence: Vec<QueryReadReceipt>,
    stop: IndexStop,
}

impl RetainedBytes for ModuleMutationIndex {
    fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::domain_memo::hash_table_allocation_bytes;
        // Physical heap: the table (its buckets hold the `String` headers and
        // the prefix length), each name's buffer, the retained evidence, and
        // the stop's cause.
        std::mem::size_of::<Self>()
            + hash_table_allocation_bytes(
                self.named.capacity(),
                std::mem::size_of::<(String, usize)>(),
            )
            + self
                .named
                .keys()
                .map(|name| allocation_size(name.capacity()))
                .sum::<usize>()
            + allocation_size(self.evidence.capacity() * std::mem::size_of::<QueryReadReceipt>())
            + self
                .evidence
                .iter()
                .map(QueryReadReceipt::conservative_retained_bytes)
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
/// The Python mutation memos of one analyzer input epoch: the epoch refusal
/// memo, the completed-member memo and the class cache.
///
/// The fields are private to this module, so no other module of the analyzer
/// can reach one: the only route is [`permitted_mutation_memos`], which decides
/// per question whether a retained answer's evidence could be replayed at all.
/// The bundle builds the three memos and hands them here.
pub(super) struct PythonMutationMemoSet {
    refusals:
        brokk_bifrost_analysis::analyzer::mutation_memo::EpochAnswerCache<RefusalKey, Refusal>,
    class: Arc<super::cache::PythonClassMutationCache>,
    member: Arc<
        brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo<
            brokk_bifrost_analysis::analyzer::mutation_memo::MemberCache<bool>,
        >,
    >,
}

impl PythonMutationMemoSet {
    pub(super) fn new(
        refusals: brokk_bifrost_analysis::analyzer::mutation_memo::EpochAnswerCache<
            RefusalKey,
            Refusal,
        >,
        class: Arc<super::cache::PythonClassMutationCache>,
        member: Arc<
            brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo<
                brokk_bifrost_analysis::analyzer::mutation_memo::MemberCache<bool>,
            >,
        >,
    ) -> Self {
        Self {
            refusals,
            class,
            member,
        }
    }
}

/// One question's route to the Python mutation memos.
///
/// It exists only for a question that may replay a retained answer's evidence.
/// A request whose project reads are suppressed, and a question inside an
/// enclosing project getter, cannot prove what a warm entry was built from, so
/// the gate hands them nothing: they scan for themselves and can get, publish,
/// revive and replay no entry. The decision is per question and is never
/// cached on the bundle.
pub(super) struct PermittedMutationMemos {
    set: Arc<PythonMutationMemoSet>,
}

impl PermittedMutationMemos {
    /// The request index memo of the active query, when a query scope has one.
    fn request(&self, python: &PythonAnalyzer) -> Option<Arc<PythonMutationRequestMemo>> {
        python.active_query_request_memo::<PythonMutationRequestMemo>()
    }

    /// The epoch refusal memo: a pass that stopped at a deterministic cause and
    /// may answer a later question of the same epoch.
    fn refusals(
        &self,
    ) -> &brokk_bifrost_analysis::analyzer::mutation_memo::EpochAnswerCache<RefusalKey, Refusal>
    {
        &self.set.refusals
    }

    pub(super) fn class(&self) -> &super::cache::PythonClassMutationCache {
        &self.set.class
    }

    pub(super) fn member(
        &self,
    ) -> &brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::mutation_memo::MemberCache<bool>,
    > {
        &self.set.member
    }
}

/// The gate: the mutation memos this question may use, or none when it may not
/// replay a retained answer's evidence.
pub(super) fn permitted_mutation_memos(python: &PythonAnalyzer) -> Option<PermittedMutationMemos> {
    if brokk_bifrost_core::analyzer::project_reads::project_read_memo_replay_blocked() {
        return None;
    }
    Some(PermittedMutationMemos {
        set: Arc::clone(&python.memos().mutation_memos),
    })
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

// The question's analyzer, its permitted memo handles and its request index
// memo travel together with the four scan parameters.
#[allow(clippy::too_many_arguments)]
fn indexed_member_mutation_free(
    analyzer: &dyn IAnalyzer,
    python: &PythonAnalyzer,
    memos: &PermittedMutationMemos,
    request: &PythonMutationRequestMemo,
    module: &str,
    member: &str,
    max_nodes: usize,
    stop: &QuestionStop<'_>,
) -> Option<bool> {
    let generation = analyzer.project().analysis_generation();
    let key = MutationKey {
        scope: analyzer.workspace_scope_read_key(&[Language::Python]),
        epoch: python.input_epoch(),
        generation,
    };
    // The question's own rule decides every stop here: the owner polls at
    // its entry and at its exit, and reports the request's cancellation
    // once. A fill or an answer that stopped is not kept.
    let cancellation = stop.wait_token();
    let stopped = || stop.stopped();
    let request_scope = MutationScopeKey::new(analyzer, key.scope.clone(), key.epoch, generation);
    let refusal_key = RefusalKey {
        scope: request_scope.for_epoch(),
        module: module.into(),
        member: member.into(),
        max_nodes,
    };
    if stopped() {
        return None;
    }
    if let Some(hit) = memos.refusals().get(&refusal_key)
        && request_scope.is_current(analyzer, python.input_epoch())
    {
        if stopped() {
            return None;
        }
        hit.replay();
        if stopped() {
            return None;
        }
        analyzer.record_query_incomplete(hit.value.0.clone());
        return None;
    }
    let budget = python.inner.analyzer_store().retention_budget();
    let index = published(
        analyzer,
        &request.indexes,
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
            request
                .index_fills
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let files = published(
                analyzer,
                &request.files,
                key,
                generation,
                &cancellation,
                &stopped,
                budget,
                |_| true,
                || {
                    #[cfg(test)]
                    request
                        .file_fills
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
                budget,
                &stopped,
            )
        },
    )?;
    // A stop is an explicit exit here: nothing is inserted and no cached
    // reason is reported for a question that stopped. The owner polls at its
    // exit and reports the request's cancellation once.
    if stopped() {
        return None;
    }
    // Only a pass whose every step was clean seeds the epoch refusal: the
    // refusal replays the fill's own receipt, not the walk's evidence, so a
    // pass that kept unclean evidence must not answer later requests.
    if matches!(index, BudgetedValue::Retained(_))
        && index.is_complete()
        && index.value.evidence.is_empty()
        && !index.value.named.contains_key(member)
        && request_scope.is_current(analyzer, python.input_epoch())
        && let IndexStop::Malformed(cause) | IndexStop::NodeBudget(cause) = &index.value.stop
    {
        memos
            .refusals()
            .insert(refusal_key.clone(), index.project(Refusal(cause.clone())));
        if stopped() {
            memos.refusals().invalidate(&refusal_key);
            return None;
        }
    }
    let index = &index.value;
    // A member an earlier file wrote is decided by the evidence up to that
    // file, and by nothing after it: a later failed read is that file's
    // business, not this member's. Every other answer needs the whole pass.
    let evidence = match index.named.get(member) {
        Some(&prefix) => &index.evidence[..prefix],
        None => &index.evidence[..],
    };
    for receipt in evidence {
        receipt.replay(analyzer);
    }
    if index.named.contains_key(member) {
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
    // The listing failed for this question and reported itself; the next one
    // lists again.
    let Some(inventory) = list_python_files(analyzer) else {
        return Some(Fill {
            value: PythonScanFiles {
                files: None,
                names_clean: false,
            },
            reusable: false,
        });
    };
    let inventory_reusable = inventory.reusable;
    let files = inventory.files;
    let mut named = Vec::with_capacity(files.len());
    // Every name is captured on its own, so a clean name records no per-file
    // key and the enclosing fact's verifier recomputes the scan and its names.
    // A capture that is not a closed component is kept with its entry instead
    // of being replayed here: the walk replays it when it reaches this file,
    // in order, so a failure a later file raises never changes an answer an
    // earlier file already decided. The fill stays out of the memo either way.
    let mut names_clean = true;
    for file in files {
        if stopped() {
            return None;
        }
        #[cfg(test)]
        walk_position(&file, CancelWhen::Before);
        let NamingStep {
            outcome,
            receipt,
            cause,
        } = naming_step(analyzer, &file);
        let clean = receipt.reusable_closed_component();
        let name = match outcome {
            NamingOutcome::Selected(module) if clean => ScanFileName::Clean(module),
            NamingOutcome::Selected(module) => {
                names_clean = false;
                ScanFileName::Unclean(module, receipt)
            }
            // The step's own cause, only when no reader reported the stop; the
            // receipt keeps whatever the readers did report.
            _ => {
                names_clean = false;
                // The walk never passes a file it cannot name, so no later
                // file is named either.
                named.push(NamedScanFile {
                    file,
                    name: ScanFileName::Unavailable(cause, receipt),
                    reach: Default::default(),
                });
                break;
            }
        };
        #[cfg(test)]
        walk_position(&file, CancelWhen::After);
        named.push(NamedScanFile {
            file,
            name,
            reach: Default::default(),
        });
    }
    // A test stands in for an inventory whose reads no test project can fail to
    // certify: the fill is not kept, and neither is an index built on it.
    #[cfg(test)]
    let reusable = !UNREUSABLE_INVENTORY.get() && inventory_reusable && names_clean;
    #[cfg(not(test))]
    let reusable = inventory_reusable && names_clean;
    Some(Fill {
        value: PythonScanFiles {
            files: Some(named),
            names_clean,
        },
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
    budget: &RetentionBudget,
    stopped: &dyn Fn() -> bool,
) -> Option<Fill<ModuleMutationIndex>> {
    let mut index = ModuleMutationIndex {
        named: HashMap::default(),
        evidence: Vec::new(),
        stop: IndexStop::Finished,
    };
    let Some(files) = &scan.files else {
        // The inventory already reported its own cause.
        index.stop = IndexStop::Unavailable(None);
        return Some(Fill {
            value: index,
            reusable: false,
        });
    };
    // A fill that could not name one of its files cleanly is never kept, even
    // when the walk stops before the file that raised it.
    let kept = inventory_kept && scan.names_clean;
    let mut parser = python_parser();
    let reusable = walk_files(files, stopped, |entry| {
        #[cfg(test)]
        walk_position(&entry.file, CancelWhen::Before);
        // An earlier module's walk of this file proved that this one finds
        // nothing, so the file is not read or parsed again (#19476).
        if entry
            .reach
            .get()
            .is_some_and(|reach| reach.excludes(module, max_nodes))
        {
            #[cfg(test)]
            walk_position(&entry.file, CancelWhen::After);
            return std::ops::ControlFlow::Continue(());
        }
        // Nothing raised at a walk position is replayed into the fill: it is
        // index data, kept here in walk order, and a question replays only the
        // prefix that decided it.
        let loaded = match load_file(analyzer, &mut parser, &entry.file) {
            Ok(loaded) => loaded,
            Err(unreadable) => {
                if let Some(receipt) = unreadable.receipt {
                    index.evidence.push(receipt);
                }
                index.stop = if unreadable.malformed {
                    IndexStop::Malformed(unreadable.cause.expect("malformed source has a cause"))
                } else {
                    IndexStop::Unavailable(unreadable.cause)
                };
                return std::ops::ControlFlow::Break(kept && !unreadable.transient);
            }
        };
        let clean = loaded.receipt.is_none() && matches!(entry.name, ScanFileName::Clean(_));
        if let Some(receipt) = loaded.receipt {
            index.evidence.push(receipt);
        }
        // The per-question scan names a file only after reading it, and stops
        // at the first file it cannot name: the index must stop here too, in
        // walk order, keeping the receipt that naming this file raised.
        let source_module = match &entry.name {
            ScanFileName::Clean(name) => name,
            ScanFileName::Unclean(name, receipt) => {
                index.evidence.push(receipt.clone());
                name
            }
            ScanFileName::Unavailable(cause, receipt) => {
                // A deterministic unknown spelling records nothing; an
                // operational one keeps its evidence for the questions that
                // need this file.
                if !receipt.reusable_closed_component() {
                    index.evidence.push(receipt.clone());
                }
                index.stop = IndexStop::Unavailable(cause.clone());
                return std::ops::ControlFlow::Break(false);
            }
        };
        let root = loaded.tree.root_node();
        let source = loaded.snapshot.source();
        let (facts, reach) = if clean && entry.reach.get().is_none() {
            python_module_mutation_facts_with_reach(root, source, source_module, module, max_nodes)
        } else {
            let facts =
                python_module_mutation_facts(root, source, source_module, module, max_nodes);
            (facts, None)
        };
        #[cfg(test)]
        walk_position(&entry.file, CancelWhen::After);
        if let Some(reach) = reach {
            let reach = Accounted::charged(budget, reach);
            if reach.allocation_charge().is_charged() {
                // A concurrent walk of the same file records the same reach.
                entry.reach.get_or_init(|| reach);
            }
        }
        // A member's prefix ends with the first file that writes it.
        let prefix = index.evidence.len();
        for member in facts.named {
            index.named.entry(member).or_insert(prefix);
        }
        match facts.end {
            None => std::ops::ControlFlow::Continue(()),
            Some(PythonModuleMemberMutation::Budget) => {
                index.stop = IndexStop::NodeBudget(node_budget_gap(&entry.file));
                std::ops::ControlFlow::Break(kept)
            }
            Some(PythonModuleMemberMutation::Escape(_) | PythonModuleMemberMutation::Write(_)) => {
                index.stop = IndexStop::Escape;
                std::ops::ControlFlow::Break(kept)
            }
        }
    })?
    .unwrap_or(kept);
    Some(Fill {
        value: index,
        reusable,
    })
}

#[cfg(test)]
mod tests;
