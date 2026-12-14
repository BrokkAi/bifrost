//! Request-local selection of the production Python environment.

use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperation;
use brokk_bifrost_analysis::analyzer::store_jvm_python_api::AnalyzerStoreJvmPythonApi;
pub(crate) mod definition_lookup;

use super::{PythonAnalyzer, native_environment::python_environment_root};
use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::native_points::{
    NativePointOpen, open_native_point_operation_with_input,
};
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;
use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSummaryProfile;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::FullSelectedOperation;
use brokk_bifrost_analysis::analyzer::store::{Result, StoreError, WorkspaceSnapshotId};
use brokk_bifrost_analysis::analyzer::{AuthorityInputs, FactSubject, Language};

pub(super) type PythonEnvironmentReconcileOutcome =
    Option<std::result::Result<WorkspaceSnapshotId, (WorkspaceSnapshotId, String)>>;
#[derive(Clone, Default)]
pub(super) struct PythonEnvironmentReconcileState {
    generation: u64,
    outcomes: Vec<(WorkspaceSnapshotId, std::result::Result<(), String>)>,
}
impl PythonEnvironmentReconcileState {
    fn upsert(&mut self, state: PythonEnvironmentReconcileOutcome) {
        let Some(state) = state else {
            self.outcomes.clear();
            return;
        };
        let (snapshot, result) = match state {
            Ok(snapshot) => (snapshot, Ok(())),
            Err((snapshot, message)) => (snapshot, Err(message)),
        };
        self.outcomes.retain(|(existing, _)| *existing != snapshot);
        if self.outcomes.len() >= 32 {
            drop(self.outcomes.remove(0));
        }
        self.outcomes.push((snapshot, result));
    }
}

pub use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSelectedEnvironment;

pub struct PythonNativeRequest<'a> {
    pub snapshot: WorkspaceSnapshotId,
    pub operation: Box<dyn FullSelectedOperation<'a> + 'a>,
    pub environment: PythonSelectedEnvironment,
}

/// Unavailable kinds: python_environment_unreconciled,
/// python_environment_unavailable, native_unavailable, and native_stale.
pub type PythonNativeOpen<'a> = NativePointOpen<PythonNativeRequest<'a>>;

pub(super) fn workspace_profile(
    python: &PythonAnalyzer,
    cancellation: &CancellationToken,
) -> std::result::Result<
    PythonSummaryProfile,
    super::runtime_artifact::PythonDeclaredEnvironmentError,
> {
    super::runtime_artifact::python_production_summary_profile(
        python.inner.project(),
        None, // A declared runtime is not yet consulted.
        &DependencyPackLimits::default(),
        Some(cancellation),
    )
}

/// The selected summary id of one (snapshot, profile) is plain data, but every
/// point operation of a request used to re-read it from the store (six
/// statements per open). Follow the Java import-context memo: a hit restores
/// the id and replays the read receipt of the cold lookup, so the caller's
/// ledger records the same reads; a cold lookup publishes; every refusal falls
/// back to the cold lookup. One slot, so the memo never grows with the
/// workspace; it dies with the analyzer's query read cache.
impl brokk_bifrost_core::domain_memo::ReplayEntry for PublishedSelectedSummary {}

brokk_bifrost_core::domain_memo_set! {
    #[derive(Default)]
    pub(super) struct PythonSelectedSummaryRequestMemo {
        published: brokk_bifrost_core::domain_memo::ReplayingStore<
            std::sync::Mutex<Option<std::sync::Arc<PublishedSelectedSummary>>>,
        >,
        ; test_only { pub(super) hits: std::sync::atomic::AtomicUsize }
    }
}

/// Everything the store lookup depends on. The snapshot and profile are its
/// arguments; the language content and project generation are the identities
/// the sibling Python request memos also key on.
#[derive(PartialEq, Eq)]
struct PythonSelectedSummaryKey {
    snapshot: WorkspaceSnapshotId,
    profile: PythonSummaryProfile,
    language_content: StableDigest,
    project_generation: u64,
    resolution_epoch: &'static str,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PythonSelectedSummaryReceiptKey {
    pub snapshot: WorkspaceSnapshotId,
    pub profile: PythonSummaryProfile,
    pub epoch: String,
    pub stamp: (u64, i64),
    pub candidate: Option<String>,
    pub witness: brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonEnvironmentReadyWitness,
}
impl std::hash::Hash for PythonSelectedSummaryReceiptKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.snapshot, state);
        std::hash::Hash::hash(&self.epoch, state);
        std::hash::Hash::hash(&self.stamp, state);
        std::hash::Hash::hash(&self.candidate, state);
    }
}
pub(super) struct PythonCachedSummary {
    pub summary_id: i64,
    pub receipt: std::sync::Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt>,
}
impl PythonSelectedSummaryReceiptKey {
    pub(super) fn from_ready(ready: &super::PythonSummaryReady) -> Option<Self> {
        Some(Self {
            snapshot: ready.snapshot.clone(),
            profile: ready.profile.clone(),
            epoch: ready.epoch.clone(),
            stamp: ready.stamp?,
            candidate: ready.candidate.clone(),
            witness: ready.witness,
        })
    }
    pub(super) fn heap_bytes(&self) -> usize {
        self.snapshot.workspace_id.as_str().len()
            + self.snapshot.lang.capacity()
            + self.epoch.capacity()
            + self.candidate.as_ref().map_or(0, String::capacity)
            + self.profile.roots.capacity() * std::mem::size_of::<std::path::PathBuf>()
            + self
                .profile
                .roots
                .iter()
                .map(|p| p.as_os_str().len())
                .sum::<usize>()
    }
}
struct PublishedSelectedSummary {
    key: PythonSelectedSummaryKey,
    summary: i64,
    receipt: std::sync::Arc<brokk_bifrost_analysis::analyzer::common::QueryCacheBuildReceipt>,
}

fn selected_summary(
    python: &PythonAnalyzer,
    snapshot: &WorkspaceSnapshotId,
    profile: &PythonSummaryProfile,
) -> Result<Option<i64>> {
    let store = python.inner.analyzer_store();
    let stamp = store.publication_stamp();
    let candidate_active =
        brokk_bifrost_core::analyzer::carried_context::has_candidate_publication();
    let candidate = if candidate_active {
        store.current_candidate_fence_id(&snapshot.workspace_id)
    } else {
        None
    };
    let generation = python.reconcile_generation_for(snapshot);
    let epoch = brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(python);
    let cached_key = if !candidate_active || candidate.is_some() {
        python
            .summary_receipts
            .lock()
            .expect("Python summary receipts lock poisoned")
            .iter()
            .find(|entry| {
                entry.generation == generation
                    && entry.snapshot == *snapshot
                    && entry.profile == *profile
                    && entry.epoch == epoch
                    && entry.stamp == stamp
                    && stamp.is_some()
                    && entry.candidate == candidate
            })
            .and_then(PythonSelectedSummaryReceiptKey::from_ready)
    } else {
        None
    };
    if let Some(key) = cached_key
        && let Some(cached) = python.memos().selected_summary_receipts.get(&key)
    {
        cached.receipt.replay();
        return Ok(Some(cached.summary_id));
    }
    let memo = python.active_query_request_memo::<PythonSelectedSummaryRequestMemo>();
    let key = PythonSelectedSummaryKey {
        snapshot: snapshot.clone(),
        profile: profile.clone(),
        language_content: python.inner.language_content_identity(),
        project_generation: python.inner.project().analysis_generation(),
        resolution_epoch: brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider::resolution_epoch(python),
    };
    let published = memo.as_ref().and_then(|memo| {
        memo.published
            .lock()
            .expect("Python selected summary memo poisoned")
            .clone()
    });
    if let Some(published) = published.filter(|published| published.key == key) {
        #[cfg(test)]
        memo.as_ref()
            .unwrap()
            .hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        published.receipt.replay();
        return Ok(Some(published.summary));
    }
    let (summary, receipt) =
        brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(python, || {
            AnalyzerStoreJvmPythonApi::python_selected_summary(store.as_ref(), snapshot, profile)
        });
    let summary = summary?;
    // An absent summary is not retained: reconciliation may publish it later.
    // A lookup that depended on budget or cancellation, or whose reads cannot
    // be replayed, is never retained either.
    if let Some(id) = summary
        && !receipt.has_execution_dependences()
        && receipt.unattributed_reads() == 0
    {
        let receipt = std::sync::Arc::new(receipt);
        if (!candidate_active || candidate.is_some())
            && let Some(stamp) = stamp
            && store.publication_stamp() == Some(stamp)
        {
            let incarnation = {
                let _guard = brokk_bifrost_analysis::analyzer::i_analyzer::ReadAttribution::for_receipt_verification().install();
                store
                    .capture_workspace_projection_incarnation(snapshot)
                    .ok()
            };
            if let Some(incarnation) = incarnation
                && store.publication_stamp() == Some(stamp)
            {
                let retain_key = {
                    let mut entries = python
                        .summary_receipts
                        .lock()
                        .expect("Python summary receipts lock poisoned");
                    entries
                        .iter_mut()
                        .find(|entry| {
                            entry.generation == generation
                                && entry.snapshot == *snapshot
                                && entry.profile == *profile
                                && entry.epoch == epoch
                                && entry.candidate == candidate
                                && entry.witness.incarnation == incarnation
                                && entry.witness.summary_id == Some(id)
                        })
                        .and_then(|entry| {
                            entry.stamp = Some(stamp);
                            PythonSelectedSummaryReceiptKey::from_ready(entry)
                        })
                };
                if let Some(key) = retain_key {
                    python
                        .memos()
                        .retain_selected_summary(key, id, receipt.clone());
                }
            }
        }
        if let Some(memo) = memo {
            *memo
                .published
                .lock()
                .expect("Python selected summary memo poisoned") =
                Some(std::sync::Arc::new(PublishedSelectedSummary {
                    key,
                    summary: id,
                    receipt,
                }));
        }
    }
    Ok(summary)
}

/// The memo answers readiness, not the contents of the selected source summary.
/// Equal ready answers may therefore survive edits whose semantic reads replay.
pub(super) fn reconcile_outcome_answer<T, E>(
    outcome: Option<&std::result::Result<T, E>>,
) -> Option<StableDigest> {
    match outcome {
        Some(Ok(_)) => Some(StableDigest::sha256(b"python-reconcile-ready-v1")),
        None => Some(StableDigest::sha256(b"python-reconcile-unready-v1")),
        // Diagnostics can contain checkout paths and positions. As with Go's
        // selection errors, failed readiness cannot certify a reusable answer.
        Some(Err(_)) => None,
    }
}

fn reconcile_inputs(answer: Option<StableDigest>) -> AuthorityInputs<'static> {
    match answer {
        Some(answer) => AuthorityInputs::Fact {
            language: Language::Python,
            subject: FactSubject::Named {
                name: "reconcile".into(),
            },
            answer,
        },
        None => AuthorityInputs::Unnamed,
    }
}

impl PythonAnalyzer {
    /// Return only the reconcile outcome for this exact selected snapshot.
    pub(super) fn reconcile_outcome_for(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Option<std::result::Result<(), String>> {
        self.native_environment_reconcile.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                memo.read()
                    .expect("Python reconcile lock poisoned")
                    .outcomes
                    .iter()
                    .find(|(selected, _)| selected == snapshot)
                    .map(|(_, result)| result.clone())
            },
            // Readiness is guarded by the selected source/configuration snapshot
            // and the workspace summary profile. Installed runtime/provider proof
            // is checked separately by environment binding authority.
            |outcome| reconcile_inputs(reconcile_outcome_answer(outcome.as_ref())),
        )
    }

    pub(super) fn set_reconcile_state(&self, state: PythonEnvironmentReconcileOutcome) {
        let clearing = state.is_none();
        let answer = reconcile_outcome_answer(state.as_ref());
        self.native_environment_reconcile.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                let mut guard = memo.write().expect("Python reconcile lock poisoned");
                if clearing {
                    guard.generation = guard.generation.wrapping_add(1);
                }
                guard.upsert(state);
            },
            |_| reconcile_inputs(answer),
        );
        if clearing {
            self.summary_receipts.lock().unwrap().clear();
        }
    }
    pub(super) fn reconcile_generation_for(&self, snapshot: &WorkspaceSnapshotId) -> u64 {
        self.native_environment_reconcile
            .read(
                &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
                |memo| {
                    let guard = memo.read().expect("Python reconcile lock poisoned");
                    let outcome = guard
                        .outcomes
                        .iter()
                        .find(|(selected, _)| selected == snapshot)
                        .map(|(_, result)| result);
                    (guard.generation, reconcile_outcome_answer(outcome))
                },
                |(_, answer)| reconcile_inputs(*answer),
            )
            .0
    }
    pub(super) fn detach_reconcile_state(&mut self) {
        let _guard = brokk_bifrost_analysis::analyzer::i_analyzer::ReadAttribution::for_receipt_verification().install();
        let state = self.native_environment_reconcile.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| memo.read().expect("Python reconcile lock poisoned").clone(),
            |_| reconcile_inputs(None),
        );
        self.native_environment_reconcile = std::sync::Arc::new(
            brokk_bifrost_analysis::analyzer::workspace_authority::WorkspaceAuthorityMemo::new(
                brokk_bifrost_analysis::analyzer::read_ledger::WorkspaceFactFamily::PythonEnvironmentBinding,
                std::sync::RwLock::new(state),
            ),
        );
        let receipts = self.summary_receipts.lock().unwrap().clone();
        self.summary_receipts = std::sync::Arc::new(std::sync::Mutex::new(receipts));
    }
    pub(super) fn finish_reconcile(
        &self,
        generation: u64,
        state: PythonEnvironmentReconcileOutcome,
    ) -> bool {
        let answer = reconcile_outcome_answer(state.as_ref());
        self.native_environment_reconcile.read(
            &brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(self),
            |memo| {
                let mut guard = memo.write().expect("Python reconcile lock poisoned");
                if guard.generation != generation {
                    return false;
                }
                guard.upsert(state);
                true
            },
            |installed| reconcile_inputs(if *installed { answer } else { None }),
        )
    }

    /// Publish coordinated native fixture inputs without selecting native product dispatch.
    /// Differential tests use it to keep a legacy product oracle while the native
    /// side reads the same store; it goes away with the trial selector.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn prepare_native_environment_for_test(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
        use brokk_bifrost_core::analyzer::Language;

        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("python").ok_or_else(|| {
            self.inner
                .workspace_input_publication_error()
                .unwrap_or_else(|| {
                    StoreError::stale_resolution("selected Python snapshot unavailable")
                })
        })?;
        let project = self.inner.project();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(
                &brokk_bifrost_analysis::analyzer::parser_language_for(Language::Python)
                    .expect("Python grammar"),
            )
            .expect("compatible Python grammar");
        for file in project.analyzable_files(Language::Python)? {
            let source = project.read_source(&file)?;
            let oid = git2::Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())?;
            let tree = parser.parse(&source, None).expect("Python fixture tree");
            let mut parsed = brokk_bifrost_python::declarations::parse_python_file(
                project, &file, &source, &tree,
            );
            parsed.add_file_scope(&file, &source);
            let state = TreeSitterAnalyzer::<super::PythonAdapter>::file_state_from_parsed(
                source,
                parsed,
                false,
                Some(Vec::new()),
                true,
            );
            self.inner
                .analyzer_store()
                .write_parsed_blob_at_generation(
                    &file,
                    &brokk_bifrost_core::gitblob::BlobKey::unvaried(oid, "python"),
                    snapshot.generation,
                    self.inner.adapter(),
                    &state,
                )?;
        }
        self.reconcile_native_environment(cancellation)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn reconcile_native_environment(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        self.set_reconcile_state(None);
        let snapshot = self
            .inner
            .selected_workspace_snapshots()
            .get("python")
            .cloned()
            .ok_or_else(|| StoreError::stale_resolution("selected Python snapshot unavailable"))?;
        let generation = self.reconcile_generation_for(&snapshot);
        let profile = workspace_profile(self, cancellation)
            .map_err(|error| StoreError::new(error.to_string()))?;
        let result = self.reconcile_prepared_runtime_environment(profile, cancellation);
        let state = match &result {
            Ok(()) => Some(Ok(snapshot)),
            Err(error) if !cancellation.is_cancelled() => Some(Err((snapshot, error.to_string()))),
            Err(_) => None,
        };
        self.finish_reconcile(generation, state);
        result
    }

    pub(super) fn reconcile_prepared_runtime_environment(
        &self,
        profile: PythonSummaryProfile,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let snapshots = self.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("python").ok_or_else(|| {
            self.inner
                .workspace_input_publication_error()
                .unwrap_or_else(|| {
                    StoreError::stale_resolution("selected Python snapshot unavailable")
                })
        })?;
        let receipt = AnalyzerStoreJvmPythonApi::reconcile_python_environment(
            self.inner.analyzer_store().as_ref(),
            snapshot,
            profile,
            Box::new(python_environment_root(
                self.inner.project().root().to_owned(),
            )),
            cancellation,
        )?;
        verify_prepared_runtime_reconciliation_receipt(&receipt)
    }
}

fn verify_prepared_runtime_reconciliation_receipt(
    receipt: &brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSummaryReceipt,
) -> Result<()> {
    if !receipt.failed.is_empty() {
        return Err(StoreError::new(format!(
            "Python unit summaries failed during runtime publication: {:?}",
            receipt.failed
        )));
    }
    if receipt.cancelled {
        return Err(StoreError::cancelled(
            "Python environment reconciliation cancelled during runtime publication",
        ));
    }
    Ok(())
}

pub fn open_python_native_request<'a>(
    python: &'a PythonAnalyzer,
    cancellation: &CancellationToken,
) -> std::result::Result<PythonNativeOpen<'a>, StoreError> {
    if cancellation.is_cancelled() {
        return Ok(PythonNativeOpen::Cancelled);
    }
    let profile = match workspace_profile(python, cancellation) {
        Ok(profile) => profile,
        Err(super::runtime_artifact::PythonDeclaredEnvironmentError::Cancelled) => {
            return Ok(PythonNativeOpen::Cancelled);
        }
        Err(_) if cancellation.is_cancelled() => return Ok(PythonNativeOpen::Cancelled),
        Err(error) => {
            return Ok(PythonNativeOpen::Unavailable {
                kind: "python_environment_unavailable",
                message: error.to_string(),
            });
        }
    };
    if cancellation.is_cancelled() {
        return Ok(PythonNativeOpen::Cancelled);
    }
    let snapshots = python.inner.selected_workspace_snapshots();
    let Some(snapshot) = snapshots.get("python") else {
        return Ok(PythonNativeOpen::Unavailable {
            kind: "python_environment_unreconciled",
            message: "selected Python snapshot unavailable".into(),
        });
    };
    match python.reconcile_outcome_for(snapshot) {
        Some(Ok(())) => {}
        Some(Err(message)) => {
            return Ok(PythonNativeOpen::Unavailable {
                kind: "python_environment_unavailable",
                message,
            });
        }
        None => {
            return Ok(PythonNativeOpen::Unavailable {
                kind: "python_environment_unreconciled",
                message: format!(
                    "Python environment has not been reconciled for snapshot {snapshot:?}, Workspace profile {profile:?}"
                ),
            });
        }
    }
    let Some(summary) = selected_summary(python, snapshot, &profile)? else {
        return Ok(PythonNativeOpen::Unavailable {
            kind: "python_environment_unavailable",
            message: format!(
                "Python environment unavailable for snapshot {snapshot:?}, Workspace profile {profile:?}"
            ),
        });
    };
    let operation = match NativePointOpen::from(open_native_point_operation_with_input(
        &python.inner,
        cancellation,
        |input| input.with_analyzer(python).with_python_summaries_ready(),
    )?) {
        NativePointOpen::Ready(operation) => operation,
        NativePointOpen::Unavailable { kind, message } => {
            return Ok(PythonNativeOpen::Unavailable { kind, message });
        }
        NativePointOpen::Cancelled => return Ok(PythonNativeOpen::Cancelled),
    };
    // Coverage needs the selected mounts, so it follows the common opening and
    // reads only the overlay delta.
    let op: &dyn PythonSelectedOperation<'_> = &*operation;
    let coverage = op.python_summary_coverage(summary)?;
    Ok(PythonNativeOpen::Ready(PythonNativeRequest {
        snapshot: snapshot.clone(),
        operation,
        environment: PythonSelectedEnvironment {
            summary,
            python_version: profile.python_version,
            coverage,
        },
    }))
}

// A clean inventory proof is private to one outer request and analyzer: every
// source read it made is subsumed by the answer, with no channels to replay.
#[derive(Clone)]
struct CompleteParentInventoryKey {
    snapshot: WorkspaceSnapshotId,
    live: std::sync::Arc<brokk_bifrost_analysis::analyzer::store::liveness::LiveSnapshot>,
    project_generation: u64,
    input_epoch: u64,
}

impl PartialEq for CompleteParentInventoryKey {
    fn eq(&self, other: &Self) -> bool {
        self.snapshot == other.snapshot
            && std::sync::Arc::ptr_eq(&self.live, &other.live)
            && self.project_generation == other.project_generation
            && self.input_epoch == other.input_epoch
    }
}
impl Eq for CompleteParentInventoryKey {}

#[derive(Default)]
struct ParentInventoryState {
    closed: bool,
    complete: Option<CompleteParentInventoryKey>,
}

#[derive(Default)]
struct ParentInventoryRequestMemo {
    state: std::sync::Mutex<ParentInventoryState>,
    #[cfg(test)]
    scans: std::sync::atomic::AtomicUsize,
}

impl brokk_bifrost_core::analyzer::outer_request::RequestResource for ParentInventoryRequestMemo {
    fn close(&self) {
        let mut state = self.state.lock().expect("parent inventory memo poisoned");
        state.closed = true;
        state.complete = None;
    }
}

fn parent_inventory_memo(
    python: &PythonAnalyzer,
) -> Option<std::sync::Arc<ParentInventoryRequestMemo>> {
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    use brokk_bifrost_core::analyzer::outer_request::RequestEntryKey;
    brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()?
        .resource::<ParentInventoryRequestMemo, std::convert::Infallible>(
            RequestEntryKey::PythonParentInventory {
                owner: python.inner.request_memo_owner_id(),
            },
            || Ok(std::sync::Arc::default()),
        )
        .ok()
}

fn parent_inventory_key(python: &PythonAnalyzer) -> Option<CompleteParentInventoryKey> {
    use brokk_bifrost_analysis::analyzer::IAnalyzer;
    let request = brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()?;
    let pinned = python.inner.request_workspace_snapshots_for_reads()?;
    let selected = python.inner.selected_workspace_snapshots();
    let live = python.inner.live_snapshot();
    let snapshot = pinned.get("python")?;
    if request.is_closed()
        || python.inner.selected_membership_needs_live_source()
        || Some(snapshot) != selected.get("python")
    {
        return None;
    }
    Some(CompleteParentInventoryKey {
        snapshot: snapshot.clone(),
        live,
        project_generation: python.inner.project().analysis_generation(),
        input_epoch: python.input_epoch(),
    })
}

fn parent_inventory_ready(python: &PythonAnalyzer) -> bool {
    python.inner.indexed_source_inventory_complete() && python.inner.workspace_listing_complete()
}

pub(super) fn parent_write_inventory_complete(python: &PythonAnalyzer) -> bool {
    use brokk_bifrost_analysis::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::memo_attribution::ReadChannels;

    let Some(key) = parent_inventory_key(python) else {
        return false;
    };
    let Some(memo) = parent_inventory_memo(python) else {
        // A closed request cannot certify a read.
        return false;
    };
    // Parallel class projections share one scan. A close waits for the scan
    // and makes this cell unavailable before another result can be admitted.
    let mut state = memo.state.lock().expect("parent inventory memo poisoned");
    if state.closed {
        return false;
    }
    if state.complete.as_ref() == Some(&key)
        && parent_inventory_ready(python)
        && parent_inventory_key(python).as_ref() == Some(&key)
        && parent_inventory_ready(python)
    {
        return true;
    }
    state.complete = None;
    #[cfg(test)]
    memo.scans
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (inventory, reads) =
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_subsumed_query_read_receipt(
            python,
            || python.inner.indexed_source_files(),
        );
    let proven = inventory.complete
        && inventory.known_non_indexed.is_empty()
        && parent_inventory_key(python).as_ref() == Some(&key)
        && parent_inventory_ready(python);
    // A hit has nothing to replay only when every non-subsumable channel is
    // empty. Unclean and incomplete results are always recomputed.
    if proven
        && !reads.runtime_cache_touched
        && reads.channels == ReadChannels::default()
        && reads.first_refusal.is_none()
        && reads.first_execution_refusal.is_none()
    {
        state.complete = Some(key);
    }
    proven
}

pub(super) fn parent_write_digest(answer: (bool, bool)) -> StableDigest {
    StableDigest::sha256([u8::from(answer.0), u8::from(answer.1)])
}

pub(super) fn parent_write_answer(python: &PythonAnalyzer) -> Option<StableDigest> {
    let cancellation = python.inner.active_query_cancellation().unwrap_or_default();
    if cancellation.is_cancelled() || !parent_write_inventory_complete(python) {
        return None;
    }
    let PythonNativeOpen::Ready(request) =
        open_python_native_request(python, &cancellation).ok()?
    else {
        return None;
    };
    if !request.environment.coverage.retained().is_empty()
        || !request.environment.coverage.uncovered().is_empty()
    {
        return None;
    }
    let session =
        brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession::unbounded();
    let op: &dyn PythonSelectedOperation<'_> = &*request.operation;
    session
        .with_call_cancellation(&cancellation, || {
            op.python_parent_write_opens(&request.environment, &session)
        })
        .ok()?
        .ok()?
        .map(parent_write_digest)
}

// The operation borrows its caller's services for the lifetime of this request.
// Forward through the engine adapter so language-hook dispatch has one owner.
impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal for PythonAnalyzer {
    fn record_python_parent_write_opens(&self, answer: (bool, bool)) {
        if !parent_write_inventory_complete(self) {
            self.record_language_scope_read(Language::Python);
            return;
        }
        brokk_bifrost_analysis::analyzer::workspace_authority::record_workspace_authority_read(
            self,
            brokk_bifrost_analysis::analyzer::WorkspaceFactFamily::PythonParentWriteOpens,
            AuthorityInputs::Fact {
                language: Language::Python,
                subject: FactSubject::Whole,
                answer: parent_write_digest(answer),
            },
        );
    }

    fn refuse_read_reuse(&self) {
        // PythonAnalyzer's concrete inner analyzer owns the shared recorder
        // override; forward to it rather than the IAnalyzer default no-op.
        brokk_bifrost_analysis::analyzer::IAnalyzer::refuse_read_reuse(&self.inner);
    }

    fn record_language_scope_read(&self, language: Language) {
        use brokk_bifrost_analysis::analyzer::IAnalyzer;
        IAnalyzer::record_read(
            &self.inner,
            IAnalyzer::workspace_scope_read_key(&self.inner, &[language]),
        );
    }
}

impl brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedAnalyzerServices
    for PythonAnalyzer
{
    fn selected_read_failed(
        &self,
        error: &brokk_bifrost_analysis::analyzer::store::StoreError,
        cancelled: bool,
    ) {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .selected_read_failed(error, cancelled);
    }
    fn selected_read_recorder(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::selected_read::SelectedReadRecorder<'_>>
    {
        Some(
            brokk_bifrost_analysis::analyzer::store::selected_read::SelectedReadRecorder::new(self),
        )
    }
    fn record_selected_source_membership(
        &self,
        language: Language,
        rel_path: &str,
        selected: bool,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .record_selected_source_membership(language, rel_path, selected)
    }
    fn record_selected_dependency(
        &self,
        dependency: &brokk_bifrost_analysis::analyzer::store::selected_read::SelectedDependency,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .record_selected_dependency(dependency)
    }
    fn admit_selected_external_binding(
        &self,
        request: &brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedExternalBindingRequest<'_>,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedExternalBindingRead
    {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .admit_selected_external_binding(request, cancellation)
    }
    fn declarations_named(
        &self,
        file: &brokk_bifrost_analysis::analyzer::ProjectFile,
        name: &str,
    ) -> Vec<brokk_bifrost_analysis::analyzer::CodeUnit> {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .declarations_named(file, name)
    }
    fn verified_declaration(
        &self,
        expected: &brokk_bifrost_analysis::analyzer::CodeUnit,
    ) -> Option<brokk_bifrost_analysis::analyzer::CodeUnit> {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .verified_declaration(expected)
    }
    fn external_inventory_providers(
        &self,
        models: &brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
    ) -> std::result::Result<
        Vec<String>,
        brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
    > {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .external_inventory_providers(models)
    }
    fn jvm_acquisition(
        &self,
        models: Option<
            &brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
        >,
        source: brokk_bifrost_resolution::operation::services::SelectedJvmSourceSet,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_resolution::operation::services::SelectedJvmAcquisitionRead {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .jvm_acquisition(models, source, cancellation)
    }
    fn active_models(
        &self,
    ) -> Option<
        std::sync::Arc<
            brokk_bifrost_analysis::analyzer::store::active_models::ResolvedActiveSemanticModels,
        >,
    > {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .active_models()
    }
    fn model_authority(&self) -> Option<std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::SelectedModelAuthority + Send + Sync>>{
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .model_authority()
    }
    fn record_model_authority_read(&self, hash: &str, has_overlay: bool) {
        // The operation's provider gate reads its model authority, so the
        // authority digest must reach this analyzer's read frame.
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .record_model_authority_read(hash, has_overlay);
    }
    fn record_absent_model_authority_read(
        &self,
        digest: Option<brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest>,
    ) {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .record_absent_model_authority_read(digest);
    }
    fn record_source_read(&self, file: &brokk_bifrost_analysis::analyzer::ProjectFile) {
        brokk_bifrost_analysis::analyzer::native_points::selected_analyzer_services(self)
            .record_source_read(file)
    }
}

impl brokk_bifrost_analysis::analyzer::store::selected_read::SelectedReadRecording
    for PythonAnalyzer
{
    fn recording_active(&self) -> bool {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .recording_active()
    }
    fn capture(
        &self,
        work: &mut dyn FnMut() -> brokk_bifrost_analysis::analyzer::store::Result<()>,
    ) -> (
        brokk_bifrost_analysis::analyzer::store::Result<()>,
        std::sync::Arc<dyn std::any::Any + Send + Sync>,
    ) {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .capture(work)
    }
    fn replay(&self, receipt: &(dyn std::any::Any + Send + Sync)) {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .replay(receipt);
    }
    fn reusable(&self, receipt: &(dyn std::any::Any + Send + Sync)) -> bool {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .reusable(receipt)
    }
    fn receipt_bytes(&self, receipt: &(dyn std::any::Any + Send + Sync)) -> usize {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .receipt_bytes(receipt)
    }
    fn failed(&self, error: &brokk_bifrost_analysis::analyzer::store::StoreError, cancelled: bool) {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .failed(error, cancelled);
    }
    fn matches_frame(
        &self,
        owner: brokk_bifrost_analysis::analyzer::semantic::derivation::DerivationKindId,
        revision: &dyn std::any::Any,
        authority: &dyn std::any::Any,
        inventory: &dyn brokk_bifrost_analysis::analyzer::inventory::SelectedMountInventory,
    ) -> bool {
        brokk_bifrost_analysis::analyzer::selected_services::AnalyzerSelectedServices(self)
            .matches_frame(owner, revision, authority, inventory)
    }
}

#[cfg(test)]
mod runtime_reconcile_tests {
    use super::verify_prepared_runtime_reconciliation_receipt;
    use brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSummaryReceipt;

    #[test]
    fn standalone_python_refuses_until_resolution_is_prepared() {
        use super::{PythonAnalyzer, PythonNativeOpen, open_python_native_request};
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language, ResolutionEnsureOutcome};
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "value = 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = brokk_bifrost_analysis::CancellationToken::new();
        assert!(matches!(
            open_python_native_request(&analyzer, &token).unwrap(),
            PythonNativeOpen::Unavailable {
                kind: "python_environment_unreconciled",
                ..
            }
        ));
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(matches!(
            open_python_native_request(&analyzer, &token).unwrap(),
            PythonNativeOpen::Ready(_)
        ));
    }

    #[test]
    fn pack_activation_clone_keeps_live_python_reconciliation() {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("a.py", "def f():\n    return 1\n")
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(fixture.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let token = brokk_bifrost_analysis::CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Python], &token, &token)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let live = resolve_analyzer::<super::PythonAnalyzer>(workspace.analyzer()).unwrap();
        assert!(matches!(
            super::open_python_native_request(live, &token).unwrap(),
            super::PythonNativeOpen::Ready(_)
        ));
        let receipts = live.summary_receipts.lock().unwrap().len();
        assert!(receipts > 0);
        let candidate = workspace.clone_for_pack_activation();
        let python = resolve_analyzer::<super::PythonAnalyzer>(candidate.analyzer()).unwrap();
        python.set_reconcile_state(None);
        assert_eq!(live.summary_receipts.lock().unwrap().len(), receipts);
        assert!(matches!(
            super::open_python_native_request(live, &token).unwrap(),
            super::PythonNativeOpen::Ready(_)
        ));
    }

    #[test]
    fn warm_python_environment_readiness_and_summary_do_not_read_sql() {
        use super::{PythonAnalyzer, selected_summary, workspace_profile};
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionEnsureOutcome,
        };
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language};
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "def f():\n    return 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = brokk_bifrost_analysis::CancellationToken::new();
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let snapshots = analyzer.inner.selected_workspace_snapshots();
        let snapshot = snapshots.get("python").unwrap();
        let profile = workspace_profile(&analyzer, &token).unwrap();
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        brokk_bifrost_store::analyzer::store::test_support::with_store_resolution_read_audit(
            concrete,
            true,
            |audit| {
                audit.set_enabled(false);
                assert!(
                    analyzer
                        .resolution_context_ready(
                            store,
                            analyzer.resolution_epoch(),
                            &brokk_bifrost_analysis::CancellationToken::default()
                        )
                        .unwrap()
                );
                audit.set_enabled(true);
                assert!(
                    analyzer
                        .resolution_context_ready(
                            store,
                            analyzer.resolution_epoch(),
                            &brokk_bifrost_analysis::CancellationToken::default()
                        )
                        .unwrap()
                );
                assert!(
                    selected_summary(&analyzer, snapshot, &profile)
                        .unwrap()
                        .is_some()
                );
                assert!(audit.violations().is_empty(), "{:?}", audit.violations());
            },
        );
    }

    #[test]
    fn selected_summary_receipts_charge_and_fall_back_after_eviction() {
        use super::{PythonAnalyzer, selected_summary, workspace_profile};
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language, ResolutionEnsureOutcome};
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "value = 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = brokk_bifrost_analysis::CancellationToken::new();
        assert!(matches!(
            analyzer
                .ensure_resolution_for_tool(&token, &token)
                .expect("ensure"),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let snapshot = analyzer.inner.selected_workspace_snapshots()["python"].clone();
        let profile = workspace_profile(&analyzer, &token).expect("profile");
        let first = selected_summary(&analyzer, &snapshot, &profile)
            .expect("summary")
            .expect("selected");
        let memos = analyzer.memos();
        assert!(
            memos
                .selected_summary_receipts
                .region()
                .stats()
                .accounted_bytes
                > 0
        );
        memos.selected_summary_receipts.invalidate_all();
        let second = selected_summary(&analyzer, &snapshot, &profile)
            .expect("fallback")
            .expect("selected");
        assert_eq!(first, second);
        let key = {
            let entries = analyzer.summary_receipts.lock().expect("readiness lock");
            super::PythonSelectedSummaryReceiptKey::from_ready(entries.first().expect("readiness"))
                .expect("stamped")
        };
        memos.selected_summary_receipts.invalidate_all();
        let (_, oversized) = brokk_bifrost_analysis::analyzer::common::capture_query_cache_build(
            &analyzer,
            || {
                brokk_bifrost_analysis::analyzer::i_analyzer::record_captured_read_incomplete_for_test(
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceGap("x".repeat(1 << 20).into())
            );
            },
        );
        assert!(
            !oversized
                .replayable_within_cap_labeled("python.selected_summary", || "oversized".into())
        );
        memos.retain_selected_summary(key.clone(), first, std::sync::Arc::new(oversized));
        assert!(
            memos.selected_summary_receipts.get(&key).is_none(),
            "oversized receipt was retained"
        );
    }

    #[test]
    fn readiness_succeeds_without_quiescent_publication_stamp() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::resolution_backfill::{
            ResolutionBackfillProvider, ResolutionEnsureOutcome,
        };
        use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language};
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "x = 1\n")
            .file("b.py", "x = 2\n")
            .build();
        let analyzer = super::PythonAnalyzer::new(fixture.project_dyn());
        let token = brokk_bifrost_analysis::CancellationToken::new();
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let store = analyzer.inner.analyzer_store();
        let concrete =
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref());
        use std::sync::atomic::Ordering;
        let stamp = store.publication_stamp().unwrap();
        let scans = analyzer.readiness_full_scans.load(Ordering::Relaxed);
        concrete.conn.execute(|conn| { conn.execute("UPDATE resolution_producer_epochs SET producer_epoch=producer_epoch WHERE lang='go'", []).unwrap(); });
        assert_ne!(store.publication_stamp(), Some(stamp));
        for _ in 0..2 {
            assert!(matches!(
                super::open_python_native_request(&analyzer, &token).unwrap(),
                super::PythonNativeOpen::Ready(_)
            ));
        }
        assert_eq!(
            analyzer.summary_receipts.lock().unwrap()[0].stamp,
            store.publication_stamp()
        );
        assert!(
            analyzer
                .resolution_context_ready(store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        assert_eq!(analyzer.readiness_full_scans.load(Ordering::Relaxed), scans);
        analyzer.summary_receipts.lock().unwrap().clear();
        std::thread::scope(|scope| {
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let handle = scope.spawn(move || {
                concrete.conn.execute(move |_| {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })
            });
            started_rx.recv().unwrap();
            assert!(store.publication_stamp().is_none());
            assert!(
                analyzer
                    .resolution_context_ready(
                        store,
                        analyzer.resolution_epoch(),
                        &brokk_bifrost_analysis::CancellationToken::default()
                    )
                    .unwrap()
            );
            assert_eq!(
                analyzer.readiness_full_scans.load(Ordering::Relaxed),
                scans + 1
            );
            assert!(analyzer.summary_receipts.lock().unwrap()[0].stamp.is_none());
            for _ in 0..2 {
                assert!(matches!(
                    super::open_python_native_request(&analyzer, &token).unwrap(),
                    super::PythonNativeOpen::Ready(_)
                ));
            }
            {
                let _query = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
                for _ in 0..2 {
                    assert!(matches!(
                        super::open_python_native_request(&analyzer, &token).unwrap(),
                        super::PythonNativeOpen::Ready(_)
                    ));
                }
                let memo = analyzer
                    .active_query_request_memo::<super::PythonSelectedSummaryRequestMemo>()
                    .unwrap();
                assert!(
                    memo.hits.load(Ordering::Relaxed) > 0,
                    "the held-writer request must replay its selected summary"
                );
            }
            assert!(
                analyzer
                    .resolution_context_ready(store, analyzer.resolution_epoch(), &token)
                    .unwrap()
            );
            assert_eq!(
                analyzer.readiness_full_scans.load(Ordering::Relaxed),
                scans + 1
            );
            release_tx.send(()).unwrap();
            handle.join().unwrap();
        });
        let witness = analyzer.summary_receipts.lock().unwrap()[0].witness;
        let snapshot = analyzer.inner.selected_workspace_snapshots()["python"].clone();
        let profile = super::workspace_profile(&analyzer, &token).unwrap();
        concrete.conn.execute(|conn| { conn.execute("UPDATE resolution_producer_epochs SET producer_epoch='obsolete' WHERE lang='python'", []).unwrap(); });
        assert!(
            !store
                .python_environment_witness_current(
                    &snapshot,
                    &profile,
                    analyzer.resolution_epoch(),
                    witness,
                    &token
                )
                .unwrap()
        );
        assert!(
            !analyzer
                .resolution_context_ready(store, analyzer.resolution_epoch(), &token)
                .unwrap()
        );
        assert!(matches!(
            super::open_python_native_request(&analyzer, &token).unwrap(),
            super::PythonNativeOpen::Unavailable {
                kind: "python_environment_unavailable",
                ..
            }
        ));
    }

    #[test]
    fn stale_reconcile_generation_cannot_replace_newer_state() {
        use super::PythonAnalyzer;
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::Language;
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "x = 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let snapshot = analyzer
            .inner
            .selected_workspace_snapshots()
            .get("python")
            .unwrap()
            .clone();
        let old = analyzer.reconcile_generation_for(&snapshot);
        analyzer.set_reconcile_state(None);
        let current = analyzer.reconcile_generation_for(&snapshot);
        assert_ne!(old, current);
        assert!(!analyzer.finish_reconcile(old, Some(Err((snapshot.clone(), "stale".into())))));
        assert!(analyzer.reconcile_outcome_for(&snapshot).is_none());
        assert!(analyzer.finish_reconcile(current, Some(Ok(snapshot.clone()))));
        assert!(matches!(
            analyzer.reconcile_outcome_for(&snapshot),
            Some(Ok(()))
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12614: parent-write fact replay ignored query cancellation"
    )]
    fn parent_write_replay_fails_closed_on_cancellation() {
        use super::{PythonAnalyzer, parent_write_answer};
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::CancellationToken;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, Language};

        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "class A: pass\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        crate::prepare_python_analyzer_for_test(&analyzer);
        let cancellation = CancellationToken::new();
        let _scope = AnalyzerQueryScope::with_cancellation(&analyzer, &cancellation);
        assert!(parent_write_answer(&analyzer).is_some());
        cancellation.cancel();
        assert!(parent_write_answer(&analyzer).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12614: parent-write inventory proof was rebuilt for every class"
    )]
    fn parent_inventory_is_scanned_once_per_request_selection() {
        use super::{PythonAnalyzer, parent_inventory_memo, parent_write_inventory_complete};
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, Language};
        use std::sync::atomic::Ordering;

        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "class A:\n    pass\nclass B:\n    pass\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        analyzer.isolate_input_epoch_for_test();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let memo = parent_inventory_memo(&analyzer).unwrap();
        let capture = || {
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(&analyzer, || {
                parent_write_inventory_complete(&analyzer)
            })
        };
        let (first, first_reads) = capture();
        let (second, second_reads) = capture();
        assert!(
            first && second,
            "the selected inventory must really be complete"
        );
        assert_eq!(memo.scans.load(Ordering::Relaxed), 1);
        assert_eq!(first_reads.keys(), second_reads.keys());
        assert_eq!(first_reads.channels(), second_reads.channels());
        let other_request = brokk_bifrost_core::analyzer::outer_request::OuterRequest::new();
        let other_scope = AnalyzerQueryScope::with_outer_request(&analyzer, other_request.clone());
        let other_memo = parent_inventory_memo(&analyzer).unwrap();
        assert!(!std::sync::Arc::ptr_eq(&memo, &other_memo));
        assert!(parent_write_inventory_complete(&analyzer));
        assert_eq!(other_memo.scans.load(Ordering::Relaxed), 1);
        other_request.close();
        assert!(
            !parent_write_inventory_complete(&analyzer),
            "a closed request cannot reuse a proof"
        );
        drop(other_scope);
        assert!(parent_write_inventory_complete(&analyzer));
        assert_eq!(
            memo.scans.load(Ordering::Relaxed),
            1,
            "another request must not evict this proof"
        );
        analyzer.advance_isolated_input_epoch_for_test();
        assert!(parent_write_inventory_complete(&analyzer));
        assert_eq!(
            memo.scans.load(Ordering::Relaxed),
            2,
            "a changed input epoch must recheck"
        );
        drop(_scope);

        let refused = InlineTestProject::with_language(Language::Python)
            .file("a.py", "class A:\n    pass\n")
            .file("refused.py", "\0")
            .build();
        let analyzer = PythonAnalyzer::new(refused.project_dyn());
        analyzer.isolate_input_epoch_for_test();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        let memo = parent_inventory_memo(&analyzer).unwrap();
        let capture = || {
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(&analyzer, || {
                parent_write_inventory_complete(&analyzer)
            })
        };
        let (first, first_reads) = capture();
        let (second, second_reads) = capture();
        assert!(
            !first && !second,
            "a refused source never proves completeness"
        );
        assert_eq!(
            memo.scans.load(Ordering::Relaxed),
            2,
            "incomplete proofs cannot be cached"
        );
        assert_eq!(first_reads.keys(), second_reads.keys());
        assert_eq!(first_reads.channels(), second_reads.channels());
    }

    #[test]
    fn failed_or_cancelled_python_summary_reconciliation_fails_runtime_publication() {
        let failed = PythonSummaryReceipt {
            elapsed_micros: 0,
            statements: 0,
            rows_written: 0,
            derived: 0,
            unchanged: 0,
            cancelled: false,
            failed: vec![("env:0".into(), "corrupt unit".into())],
        };
        let error = verify_prepared_runtime_reconciliation_receipt(&failed)
            .expect_err("failed Python summary units must fail prepared runtime publication");
        assert!(error.to_string().contains("corrupt unit"), "{error}");

        let cancelled = PythonSummaryReceipt {
            elapsed_micros: 0,
            statements: 0,
            rows_written: 0,
            derived: 0,
            unchanged: 0,
            cancelled: true,
            failed: vec![],
        };
        let error = verify_prepared_runtime_reconciliation_receipt(&cancelled)
            .expect_err("cancelled Python summary reconciliation must fail runtime publication");
        assert!(error.is_cancelled(), "{error}");

        let clean = PythonSummaryReceipt {
            elapsed_micros: 0,
            statements: 0,
            rows_written: 0,
            derived: 1,
            unchanged: 0,
            cancelled: false,
            failed: vec![],
        };
        verify_prepared_runtime_reconciliation_receipt(&clean).unwrap();
    }
}

#[cfg(test)]
mod readiness_regression_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider;
    use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language, ResolutionEnsureOutcome};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    #[brokk_bifrost_test_macros::hardwon("8f2427990a71: empty Python selection must be ready")]
    fn empty_python_selection_is_prepared() {
        let fixture = InlineTestProject::with_language(Language::Python).build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = CancellationToken::new();
        for _ in 0..2 {
            assert!(matches!(
                analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
                ResolutionEnsureOutcome::Ready(_)
            ));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "8f2427990a71: deleting the last Python source leaves a stale summary"
    )]
    fn last_python_file_deletion_closes_summary() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "x = 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = CancellationToken::new();
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let file = fixture.file("a.py");
        std::fs::remove_file(file.abs_path()).unwrap();
        let updated = analyzer.update(&std::collections::BTreeSet::from([file]));
        let snapshot = updated.inner.selected_workspace_snapshots()["python"].clone();
        let profile = workspace_profile(&updated, &token).unwrap();
        let store = updated.inner.analyzer_store();
        let ready = || {
            store
                .python_environment_ready(
                    &snapshot,
                    &profile,
                    updated.resolution_epoch(),
                    Box::new(super::super::native_environment::python_environment_root(
                        updated.inner.project().root().to_owned(),
                    )),
                    &token,
                )
                .unwrap()
        };
        assert!(!ready(), "the old summary must be unsettled after deletion");
        assert!(matches!(
            updated.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(ready(), "reconciliation must close the old summary");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "8f2427990a71: snapshot reconciliation states must remain independent"
    )]
    fn detached_reconciliation_preserves_sibling_snapshots() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "x = 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let snapshot = analyzer.inner.selected_workspace_snapshots()["python"].clone();
        let mut other = snapshot.clone();
        other.revision += 1;
        analyzer.set_reconcile_state(Some(Ok(snapshot.clone())));
        analyzer.set_reconcile_state(Some(Err((other.clone(), "other revision".into()))));
        assert_eq!(analyzer.reconcile_outcome_for(&snapshot), Some(Ok(())));
        assert_eq!(
            analyzer.reconcile_outcome_for(&other),
            Some(Err("other revision".into()))
        );
        let mut pinned = analyzer.clone();
        pinned.detach_reconcile_state();
        analyzer.set_reconcile_state(None);
        assert_eq!(pinned.reconcile_outcome_for(&snapshot), Some(Ok(())));
        assert_eq!(analyzer.reconcile_outcome_for(&snapshot), None);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "8f2427990a71: Python readiness must observe mid-scan cancellation"
    )]
    fn readiness_scan_observes_cancellation() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "x = 1\n")
            .file("b.py", "x = 2\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = CancellationToken::new();
        assert!(matches!(
            analyzer.ensure_resolution_for_tool(&token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        let snapshot = analyzer.inner.selected_workspace_snapshots()["python"].clone();
        let profile = workspace_profile(&analyzer, &token).unwrap();
        let store = analyzer.inner.analyzer_store();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let root = super::super::native_environment::python_environment_root(
            analyzer.inner.project().root().to_owned(),
        );
        assert!(
            !store
                .python_environment_ready(
                    &snapshot,
                    &profile,
                    analyzer.resolution_epoch(),
                    Box::new(root),
                    &cancelled
                )
                .unwrap()
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let scan = CancellationToken::new();
        let stop = scan.clone();
        let root = super::super::native_environment::python_environment_root(
            analyzer.inner.project().root().to_owned(),
        );
        assert!(
            !store
                .python_environment_ready(
                    &snapshot,
                    &profile,
                    analyzer.resolution_epoch(),
                    Box::new(move |path, inputs| {
                        count.fetch_add(1, Ordering::SeqCst);
                        stop.cancel();
                        root(path, inputs)
                    }),
                    &scan
                )
                .unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "bc55b2a7120b: committed Python summary must leave planner statistics pending until refreshed"
    )]
    fn committed_python_summary_preserves_pending_statistics_for_next_ensure() {
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("a.py", "def f():\n    return 1\n")
            .build();
        let analyzer = PythonAnalyzer::new(fixture.project_dyn());
        let token = CancellationToken::new();
        analyzer
            .prepare_native_environment_for_test(&token)
            .unwrap();
        let store = analyzer.inner.analyzer_store();
        assert_ne!(
            store.pending_resolution_statistics_version(),
            0,
            "committing a Python summary must mark planner statistics pending"
        );
        // Simulate cancellation after the summary transaction committed and
        // before ensure_resolution_context refreshed planner statistics.
        analyzer.set_reconcile_state(None);
        let outcome = analyzer.ensure_resolution_for_tool(&token, &token).unwrap();
        assert!(matches!(outcome, ResolutionEnsureOutcome::Ready(_)));
        assert_eq!(
            store.pending_resolution_statistics_version(),
            0,
            "the next ensure must drain pending statistics even when reusing the committed summary"
        );
    }
}
