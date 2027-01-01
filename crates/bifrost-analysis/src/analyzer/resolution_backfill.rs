//! Build-phase resolution preparation for selected workspace files.

use crate::CancellationToken;
use crate::analyzer::ProjectFile;
use crate::analyzer::store::{BlobKey, StoreError};
use brokk_bifrost_resolution_api::store_api::PreparedResolutionRows;

/// Type-erased access to a language analyzer's exact parse configuration.
#[doc(hidden)]
pub trait ResolutionBackfillProvider: Send + Sync {
    fn indexed_files(&self) -> Vec<ProjectFile>;
    fn selected_blob_key(&self, file: &ProjectFile) -> crate::analyzer::semantic::SelectedBlobKey;
    fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots>;
    fn store(&self) -> &Arc<AnalyzerStore>;
    fn can_write(&self) -> bool;
    fn resolution_epoch(&self) -> &'static str;
    fn warm_view_identity(&self) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)>;
    fn resolution_context_identity(&self) -> Option<StableDigest> {
        None
    }
    /// Stable inputs hashed into the in-flight preparation key (`language_plan`).
    /// Defaults to [`Self::resolution_context_identity`] for providers whose
    /// context identity does not advance during publication.
    fn resolution_flight_identity(&self) -> Option<StableDigest> {
        self.resolution_context_identity()
    }
    fn resolution_context_warm_cacheable(&self) -> bool {
        true
    }
    fn resolution_epoch_rotated(&self) {}
    fn resolution_context_ready(
        &self,
        _store: &Arc<AnalyzerStore>,
        _epoch: &str,
        _cancellation: &CancellationToken,
    ) -> Result<bool, StoreError> {
        Ok(true)
    }
    fn ensure_resolution_context(
        &self,
        _store: &Arc<AnalyzerStore>,
        _cancel: &CancellationToken,
    ) -> Result<ResolutionContextEnsureOutcome, StoreError> {
        Ok(ResolutionContextEnsureOutcome::Ready)
    }
    fn possible_projections(&self, file: &ProjectFile) -> &'static [&'static str];
    fn prepare_resolution(
        &self,
        file: &ProjectFile,
        key: &BlobKey,
        max_source_bytes: usize,
        cancellation: &CancellationToken,
    ) -> Result<Option<PreparedResolutionRows>, StoreError>;
}

// Define the stable diagnostic labels and the test inventory together.
macro_rules! resolution_sites {
    ($($site:ident => $label:literal,)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ResolutionNotPreparedSite { $($site,)+ }

        impl ResolutionNotPreparedSite {
            #[cfg(test)]
            const ALL: &[Self] = &[$(Self::$site,)+];

            pub const fn label(self) -> &'static str {
                match self { $(Self::$site => $label,)+ }
            }
        }
    };
}

resolution_sites! {
    ToolProviderMissing => "tool_provider_missing",
    PlanInvalidated => "plan_invalidated",
    PlanChangedAfterEnsure => "plan_changed_after_ensure",
    DeferredCompletionRefused => "deferred_completion_refused",
    ProviderFailed => "provider_failed",
    UnsupportedFiles => "unsupported_files",
    UnresolvedPlanKeys => "unresolved_plan_keys",
    MissingRows => "missing_rows",
    ContextUnready => "context_unready",
    SnapshotMissing => "snapshot_missing",
    CandidateFenceMissing => "candidate_fence_missing",
    CandidateIrreversible => "candidate_irreversible",
    ReportMissing => "report_missing",
    ReportNonterminal => "report_nonterminal",
    WriteEpochMissing => "write_epoch_missing",
    QuiescentProofMissing => "quiescent_proof_missing",
    CandidatePublicationUnconfirmed => "candidate_publication_unconfirmed",
    ReadinessDerivationMissing => "readiness_derivation_missing",
    SummaryVerificationFailed => "summary_verification_failed",
    CandidateBuildActive => "candidate_build_active",
    ReconcileErrorSuperseded => "reconcile_error_superseded",
    ReconcileSuccessSuperseded => "reconcile_success_superseded",
}

/// Equality and hashing compare the classification only: `detail` is the
/// producer's error text for human-facing messages and may name temporary
/// paths, so it never distinguishes two causes.
#[derive(Clone, Debug)]
pub struct ResolutionNotPreparedCause {
    pub language: Option<Language>,
    pub site: ResolutionNotPreparedSite,
    /// The producer's own error text, when its refusal has one to name.
    pub detail: Option<Arc<str>>,
}

impl PartialEq for ResolutionNotPreparedCause {
    fn eq(&self, other: &Self) -> bool {
        (self.language, self.site) == (other.language, other.site)
    }
}

impl Eq for ResolutionNotPreparedCause {}

impl std::hash::Hash for ResolutionNotPreparedCause {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self.language, self.site).hash(state);
    }
}

impl std::fmt::Display for ResolutionNotPreparedCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(language) = self.language {
            write!(f, "{}/", language.config_label())?;
        }
        f.write_str(self.site.label())?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}

impl ResolutionNotPreparedCause {
    fn new(language: Language, site: ResolutionNotPreparedSite) -> Self {
        Self {
            language: Some(language),
            site,
            detail: None,
        }
    }

    pub fn snapshot_message(&self) -> String {
        format!(
            "resolution is not prepared for this snapshot{}",
            self.message_suffix()
        )
    }

    pub fn files_message(&self, missing_count: usize) -> String {
        format!(
            "resolution is not prepared for {missing_count} file(s){}",
            self.message_suffix()
        )
    }

    pub fn message_suffix(&self) -> String {
        format!(" (cause: {self})")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionContextEnsureOutcome {
    Ready,
    Cancelled,
    NotPrepared(ResolutionNotPreparedSite),
    /// The provider failed; the text names its error.
    Failed(String),
}

thread_local! { static ENSURING_RESOLUTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
struct EnsureGuard;
impl EnsureGuard {
    fn enter() -> Self {
        ENSURING_RESOLUTION
            .with(|active| assert!(!active.replace(true), "re-entrant resolution ensure"));
        Self
    }
}
impl Drop for EnsureGuard {
    fn drop(&mut self) {
        ENSURING_RESOLUTION.with(|active| active.set(false));
    }
}

use crate::analyzer::semantic::{LengthDelimitedDigest, SelectedBlobKey, StableDigest};
use crate::analyzer::store::{AnalyzerStore, CompleteAnalysisBlobRequest, GenerationId};
use crate::analyzer::{Language, WorkspaceAnalyzer};
use crate::hash::HashMap;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

const WARM_READY_CACHE_LIMIT: usize = 256;

struct WarmProbe {
    live_snapshot: Weak<dyn std::any::Any + Send + Sync>,
    selected_snapshots_digest: StableDigest,
    context_identity: Option<StableDigest>,
    epoch: &'static str,
    publication_stamp: (u64, i64),
}

impl WarmProbe {
    fn same_view(&self, other: &Self) -> bool {
        Weak::ptr_eq(&self.live_snapshot, &other.live_snapshot)
            && self.selected_snapshots_digest == other.selected_snapshots_digest
            && self.context_identity == other.context_identity
            && self.epoch == other.epoch
            && self.publication_stamp == other.publication_stamp
    }
}

struct WarmReadyEntry {
    store_lifetime: Weak<()>,
    language: Language,
    probe: WarmProbe,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum StorePublicationKey {
    Persistent(std::path::PathBuf),
    Ephemeral(usize),
}

fn store_publication_key(store: &Arc<AnalyzerStore>) -> StorePublicationKey {
    if let Some(path) = store.db_path().filter(|_| !store.is_ephemeral()) {
        StorePublicationKey::Persistent(
            std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
        )
    } else {
        StorePublicationKey::Ephemeral(store.lifetime().as_ptr() as usize)
    }
}

static WARM_READY_CACHE: Mutex<Vec<WarmReadyEntry>> = Mutex::new(Vec::new());
// A publication must register its refresh before a warm proof for the same
// backing database can be used. The common no-publication path takes no map lock.
static TOTAL_ACTIVE_PUBLICATIONS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_PUBLICATIONS: std::sync::LazyLock<Mutex<HashMap<StorePublicationKey, usize>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::default()));

fn has_active_publications(store: &Arc<AnalyzerStore>) -> bool {
    if TOTAL_ACTIVE_PUBLICATIONS.load(Ordering::SeqCst) == 0 {
        return false;
    }
    let key = store_publication_key(store);
    ACTIVE_PUBLICATIONS
        .lock()
        .expect("resolution publications poisoned")
        .contains_key(&key)
}

struct PublicationGuard {
    key: StorePublicationKey,
}
impl PublicationGuard {
    fn new(store: &Arc<AnalyzerStore>) -> Self {
        let key = store_publication_key(store);
        let mut active = ACTIVE_PUBLICATIONS
            .lock()
            .expect("resolution publications poisoned");
        *active.entry(key.clone()).or_default() += 1;
        TOTAL_ACTIVE_PUBLICATIONS.fetch_add(1, Ordering::SeqCst);
        Self { key }
    }
}
impl Drop for PublicationGuard {
    fn drop(&mut self) {
        let mut active = ACTIVE_PUBLICATIONS
            .lock()
            .expect("resolution publications poisoned");
        let count = active
            .get_mut(&self.key)
            .expect("registered resolution publication");
        *count -= 1;
        if *count == 0 {
            active.remove(&self.key);
        }
        TOTAL_ACTIVE_PUBLICATIONS.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(any(test, feature = "test-support"))]
type CompletenessChecks = Mutex<Vec<(Weak<()>, usize)>>;

#[cfg(any(test, feature = "test-support"))]
static COMPLETENESS_CHECKS: std::sync::LazyLock<CompletenessChecks> =
    std::sync::LazyLock::new(|| Mutex::new(Vec::new()));

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolution_completeness_check_count_for_test(store: &Arc<AnalyzerStore>) -> usize {
    let lifetime = store.lifetime();
    COMPLETENESS_CHECKS
        .lock()
        .unwrap()
        .iter()
        .find(|(key, _)| Weak::ptr_eq(key, &lifetime))
        .map_or(0, |(_, count)| *count)
}

#[cfg(any(test, feature = "test-support"))]
fn record_completeness_check(store: &Arc<AnalyzerStore>) {
    let lifetime = store.lifetime();
    let mut counts = COMPLETENESS_CHECKS.lock().unwrap();
    counts.retain(|(key, _)| key.strong_count() > 0);
    if let Some((_, count)) = counts
        .iter_mut()
        .find(|(key, _)| Weak::ptr_eq(key, &lifetime))
    {
        *count += 1;
    } else {
        counts.push((lifetime, 1));
    }
}

fn mark_pending_stats(store: &Arc<AnalyzerStore>) {
    store.mark_pending_resolution_statistics();
}

fn has_pending_stats(store: &Arc<AnalyzerStore>) -> bool {
    store.pending_resolution_statistics_version() != 0
}

fn refresh_pending_stats(
    store: &Arc<AnalyzerStore>,
    cancel: &CancellationToken,
) -> Result<Option<bool>, StoreError> {
    let version = store.pending_resolution_statistics_version();
    if version == 0 {
        return Ok(Some(false));
    }
    if cancel.is_cancelled() {
        return Ok(None);
    }
    let _lock = match store.db_path() {
        Some(path) => {
            match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                path,
                "refreshing planner statistics after resolution",
                cancel,
            ) {
                Ok(lock) => Some(lock),
                Err(_) if cancel.is_cancelled() => return Ok(None),
                Err(error) => {
                    return Err(StoreError::new(format!(
                        "could not lock analyzer cache: {error}"
                    )));
                }
            }
        }
        None => None,
    };
    if cancel.is_cancelled() {
        return Ok(None);
    }
    let refreshed = if brokk_bifrost_core::cache_gc::planner_statistics_enabled() {
        store.refresh_planner_statistics_if_stale()?.is_some()
    } else {
        false
    };
    store.clear_pending_resolution_statistics(version);
    Ok(Some(refreshed))
}

fn capture_warm_probe(
    view: &ResolutionView,
    store: &Arc<AnalyzerStore>,
    language: Language,
) -> Option<WarmProbe> {
    if brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() {
        return None;
    }
    if view.python_pending(language) {
        return None;
    }
    let provider = view.provider(language)?;
    let (live_snapshot, selected_snapshots_digest) = provider.warm_view_identity()?;
    Some(WarmProbe {
        live_snapshot,
        selected_snapshots_digest,
        context_identity: provider.resolution_context_identity(),
        epoch: provider.resolution_epoch(),
        publication_stamp: store.publication_stamp()?,
    })
}

fn warm_entry_matches(
    entry: &WarmReadyEntry,
    lifetime: &Weak<()>,
    language: Language,
    probe: &WarmProbe,
) -> bool {
    entry.language == language
        && Weak::ptr_eq(&entry.store_lifetime, lifetime)
        && Weak::ptr_eq(&entry.probe.live_snapshot, &probe.live_snapshot)
        && entry.probe.selected_snapshots_digest == probe.selected_snapshots_digest
        && entry.probe.context_identity == probe.context_identity
        && entry.probe.epoch == probe.epoch
        && entry.probe.publication_stamp == probe.publication_stamp
}

fn warm_ready(
    view: &ResolutionView,
    store: &Arc<AnalyzerStore>,
    languages: &[Language],
    cancel: &CancellationToken,
) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if test_verify_gate::is_armed(store) {
        return false;
    }
    if has_active_publications(store) || has_pending_stats(store) {
        return false;
    }
    let start = store.publication_stamp();
    let lifetime = store.lifetime();
    for &language in languages {
        let Some(probe) = capture_warm_probe(view, store, language) else {
            return false;
        };
        if Some(probe.publication_stamp) != start || active_store_language(store, language) {
            return false;
        }
        let (exact, same_inputs) = {
            let mut cache = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
            cache.retain(|e| {
                e.store_lifetime.strong_count() > 0 && e.probe.live_snapshot.strong_count() > 0
            });
            let exact = cache
                .iter()
                .any(|entry| warm_entry_matches(entry, &lifetime, language, &probe));
            let same_inputs = cache.iter().any(|entry| {
                entry.language == language
                    && Weak::ptr_eq(&entry.store_lifetime, &lifetime)
                    && Weak::ptr_eq(&entry.probe.live_snapshot, &probe.live_snapshot)
                    && entry.probe.selected_snapshots_digest == probe.selected_snapshots_digest
                    && entry.probe.epoch == probe.epoch
                    && entry.probe.publication_stamp == probe.publication_stamp
            });
            (exact, same_inputs)
        };
        if exact
            && view
                .provider(language)
                .is_none_or(|p| p.resolution_context_warm_cacheable())
        {
            continue;
        }
        if !same_inputs || cancel.is_cancelled() {
            return false;
        }
        let Some(provider) = view.provider(language) else {
            return false;
        };
        if !matches!(
            provider.resolution_context_ready(store, probe.epoch, cancel),
            Ok(true)
        ) {
            return false;
        }
        let Some(refreshed) = capture_warm_probe(view, store, language) else {
            return false;
        };
        if !provider.resolution_context_warm_cacheable()
            || cancel.is_cancelled()
            || !Weak::ptr_eq(&refreshed.live_snapshot, &probe.live_snapshot)
            || refreshed.selected_snapshots_digest != probe.selected_snapshots_digest
            || refreshed.epoch != probe.epoch
            || Some(refreshed.publication_stamp) != start
            || store.publication_stamp() != start
            || has_active_publications(store)
            || has_pending_stats(store)
            || active_store_language(store, language)
        {
            return false;
        }
        let mut cache = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
        if !cache
            .iter()
            .any(|entry| warm_entry_matches(entry, &lifetime, language, &refreshed))
        {
            if cache.len() == WARM_READY_CACHE_LIMIT {
                cache.remove(0);
            }
            cache.push(WarmReadyEntry {
                store_lifetime: lifetime.clone(),
                language,
                probe: refreshed,
            });
        }
    }
    start.is_some()
        && languages.iter().all(|&language| {
            view.provider(language)
                .is_none_or(|p| p.resolution_context_warm_cacheable())
        })
        && start == store.publication_stamp()
        && !has_pending_stats(store)
        && !has_active_publications(store)
        && !languages
            .iter()
            .any(|&language| active_store_language(store, language))
}

fn cache_verified(
    view: &ResolutionView,
    store: &Arc<AnalyzerStore>,
    languages: &[Language],
    stamp: (u64, i64),
    before: &[Option<WarmProbe>],
) {
    if has_active_publications(store) || has_pending_stats(store) {
        return;
    }
    let lifetime = store.lifetime();
    let mut probes = Vec::new();
    for (&language, previous) in languages.iter().zip(before) {
        let Some(probe) = capture_warm_probe(view, store, language) else {
            return;
        };
        if !view
            .provider(language)
            .is_none_or(|p| p.resolution_context_warm_cacheable())
            || probe.publication_stamp != stamp
            || !previous
                .as_ref()
                .is_some_and(|previous| previous.same_view(&probe))
            || active_store_language(store, language)
        {
            return;
        }
        probes.push((language, probe));
    }
    if store.publication_stamp() != Some(stamp)
        || has_pending_stats(store)
        || has_active_publications(store)
    {
        return;
    }
    let mut cache = WARM_READY_CACHE.lock().expect("warm-ready cache poisoned");
    cache.retain(|e| {
        e.store_lifetime.strong_count() > 0 && e.probe.live_snapshot.strong_count() > 0
    });
    for (language, probe) in probes {
        if !cache
            .iter()
            .any(|entry| warm_entry_matches(entry, &lifetime, language, &probe))
        {
            if cache.len() == WARM_READY_CACHE_LIMIT {
                cache.remove(0);
            }
            cache.push(WarmReadyEntry {
                store_lifetime: lifetime.clone(),
                language,
                probe,
            });
        }
    }
}

enum ResolutionView<'a> {
    Workspace(&'a WorkspaceAnalyzer),
    Standalone {
        language: Language,
        provider: Arc<dyn ResolutionBackfillProvider>,
        #[cfg(test)]
        runtime_cache:
            Option<Arc<crate::analyzer::semantic_model::runtime::SemanticModelRuntimeCache>>,
    },
}

// Only a newly spawned flight can outlive the caller's workspace.
enum OwnedResolutionView {
    Workspace(WorkspaceAnalyzer),
    Standalone {
        language: Language,
        provider: Arc<dyn ResolutionBackfillProvider>,
        #[cfg(test)]
        runtime_cache:
            Option<Arc<crate::analyzer::semantic_model::runtime::SemanticModelRuntimeCache>>,
    },
}

impl OwnedResolutionView {
    fn as_view(&self) -> ResolutionView<'_> {
        match self {
            Self::Workspace(workspace) => ResolutionView::Workspace(workspace),
            Self::Standalone {
                language,
                provider,
                #[cfg(test)]
                runtime_cache,
            } => ResolutionView::Standalone {
                language: *language,
                provider: Arc::clone(provider),
                #[cfg(test)]
                runtime_cache: runtime_cache.clone(),
            },
        }
    }
}

impl ResolutionView<'_> {
    fn for_worker(&self) -> OwnedResolutionView {
        match self {
            Self::Workspace(workspace) => OwnedResolutionView::Workspace((*workspace).clone()),
            Self::Standalone {
                language,
                provider,
                #[cfg(test)]
                runtime_cache,
            } => OwnedResolutionView::Standalone {
                language: *language,
                provider: Arc::clone(provider),
                #[cfg(test)]
                runtime_cache: runtime_cache.clone(),
            },
        }
    }

    fn store(&self) -> Option<&Arc<AnalyzerStore>> {
        match self {
            Self::Workspace(workspace) => workspace.store(),
            Self::Standalone { provider, .. } => Some(provider.store()),
        }
    }
    fn provider(&self, language: Language) -> Option<&dyn ResolutionBackfillProvider> {
        match self {
            Self::Workspace(WorkspaceAnalyzer::Multi(multi)) => multi
                .delegates()
                .get(&language)?
                .resolution_backfill_provider(),
            Self::Workspace(WorkspaceAnalyzer::Empty(_)) => None,
            Self::Standalone {
                language: selected,
                provider,
                ..
            } if *selected == language => Some(provider.as_ref()),
            Self::Standalone { .. } => None,
        }
    }
    fn python_runtime_cache(
        &self,
    ) -> Option<&crate::analyzer::semantic_model::runtime::SemanticModelRuntimeCache> {
        match self {
            Self::Workspace(workspace) => {
                Some(workspace.analyzer().snapshot_caches()?.semantic_models())
            }
            #[cfg(test)]
            Self::Standalone { runtime_cache, .. } => runtime_cache.as_deref(),
            #[cfg(not(test))]
            Self::Standalone { .. } => None,
        }
    }
    fn python_pending(&self, language: Language) -> bool {
        if language != Language::Python {
            return false;
        }
        let Some(snapshots) = self.selected_snapshots(language) else {
            return false;
        };
        let Some(snapshot) = snapshots.get("python") else {
            return false;
        };
        self.python_runtime_cache()
            .is_some_and(|cache| cache.pending_python_runtime_token(snapshot).is_some())
    }
    fn python_runtime_retired(&self, language: Language) -> bool {
        language == Language::Python
            && self
                .python_runtime_cache()
                .is_some_and(|cache| cache.pending_runtime_recovery().is_some())
    }
    fn context_ready(
        &self,
        store: &Arc<AnalyzerStore>,
        language: Language,
        epoch: &str,
        cancellation: &CancellationToken,
    ) -> Result<bool, StoreError> {
        Ok(!self.python_runtime_retired(language)
            && !self.python_pending(language)
            && self
                .provider(language)
                .expect("plan has provider")
                .resolution_context_ready(store, epoch, cancellation)?)
    }
    fn path(&self) -> Option<std::path::PathBuf> {
        match self {
            Self::Workspace(workspace) => workspace.persisted_store_path(),
            Self::Standalone { provider, .. } => {
                provider.store().db_path().map(std::path::Path::to_path_buf)
            }
        }
    }

    fn selected_snapshots(
        &self,
        language: Language,
    ) -> Option<Arc<crate::analyzer::store::WorkspaceSnapshots>> {
        match self {
            Self::Workspace(WorkspaceAnalyzer::Multi(multi)) => multi
                .delegates()
                .get(&language)?
                .analyzer()
                .selected_workspace_snapshots_for_reads(),
            Self::Workspace(WorkspaceAnalyzer::Empty(_)) => None,
            Self::Standalone {
                language: selected,
                provider,
                ..
            } if *selected == language => Some(provider.selected_snapshots()),
            Self::Standalone { .. } => None,
        }
    }
}

struct LanguagePlan {
    python_snapshot: Option<crate::analyzer::store::WorkspaceSnapshotId>,
    python_token: Option<u64>,
    epoch: &'static str,
    requests: Vec<CompleteAnalysisBlobRequest>,
    generations: HashMap<String, GenerationId>,
    files: HashMap<BlobKey, (Vec<ProjectFile>, Option<u64>)>,
    unresolved: usize,
    digest: StableDigest,
}

fn language_plan(
    view: &ResolutionView,
    store: &Arc<AnalyzerStore>,
    language: Language,
) -> Result<Option<LanguagePlan>, StoreError> {
    let Some(resolution) = view.provider(language) else {
        return Ok(None);
    };
    let mut files: HashMap<BlobKey, (Vec<ProjectFile>, Option<u64>)> = HashMap::default();
    let mut projections: HashMap<BlobKey, BTreeSet<String>> = HashMap::default();
    let mut unresolved = 0usize;
    for file in resolution.indexed_files() {
        match resolution.selected_blob_key(&file) {
            SelectedBlobKey::Persisted { key, source_bytes } => {
                let additional = resolution.possible_projections(&file);
                projections
                    .entry(key.clone())
                    .or_default()
                    .extend(additional.iter().map(|s| (*s).to_owned()));
                let mut add_file = |key| {
                    let entry = files.entry(key).or_default();
                    entry.0.push(file.clone());
                    entry.1 = match (entry.1, source_bytes) {
                        (Some(first), Some(next)) => Some(first.max(next)),
                        (first, next) => first.or(next),
                    };
                };
                add_file(key.clone());
                for language in additional {
                    let mut projected = key.clone();
                    projected.lang = (*language).to_owned();
                    add_file(projected);
                }
            }
            SelectedBlobKey::Overlay => {}
            SelectedBlobKey::Unresolved => unresolved = unresolved.saturating_add(1),
        }
    }
    let mut requests = projections
        .into_iter()
        .map(|(key, additional)| CompleteAnalysisBlobRequest::new(key, additional))
        .collect::<Vec<_>>();
    requests.sort_unstable_by(|a, b| {
        (a.storage_language(), a.oid(), a.key().variant).cmp(&(
            b.storage_language(),
            b.oid(),
            b.key().variant,
        ))
    });
    let selected_snapshots = view.selected_snapshots(language);
    let python_snapshot = (language == Language::Python)
        .then(|| selected_snapshots.as_ref()?.get("python").cloned())
        .flatten();
    let python_token = python_snapshot.as_ref().and_then(|snapshot| {
        view.python_runtime_cache()?
            .pending_python_runtime_token(snapshot)
    });
    let mut generations = HashMap::default();
    if let Some(selected) = &selected_snapshots {
        for (lang, snapshot) in selected.iter() {
            generations.insert(lang.clone(), snapshot.generation);
        }
    }
    for request in &requests {
        for lang in std::iter::once(request.storage_language()).chain(
            request
                .possible_additional_storage_languages()
                .iter()
                .map(String::as_str),
        ) {
            if !generations.contains_key(lang) {
                generations.insert(lang.to_owned(), store.current_generation(lang)?);
            }
        }
    }
    let mut keys = requests
        .iter()
        .map(|r| {
            (
                r.storage_language().to_owned(),
                r.oid().as_bytes().to_vec(),
                r.key().variant.as_bytes().to_vec(),
                r.possible_additional_storage_languages().to_vec(),
            )
        })
        .collect::<Vec<_>>();
    keys.sort();
    let mut digest = LengthDelimitedDigest::new(b"bifrost-resolution-ensure-selection:v1");
    if let Some(identity) = resolution.resolution_flight_identity() {
        digest.push(identity.as_bytes());
    }
    if let Some(selected) = &selected_snapshots {
        let mut snapshots = selected.iter().collect::<Vec<_>>();
        snapshots.sort_by_key(|(language, _)| *language);
        for (lang, snapshot) in snapshots {
            digest.push(lang.as_bytes());
            digest.push(snapshot.workspace_id.as_str().as_bytes());
            digest.push(&snapshot.generation.get().to_le_bytes());
            digest.push(&snapshot.revision.to_le_bytes());
        }
    }
    if let Some(token) = python_token {
        digest.push(&token.to_le_bytes());
    }
    for (lang, oid, variant, additional) in keys {
        digest.push(lang.as_bytes());
        digest.push(&oid);
        digest.push(&variant);
        digest.push(&generations[&lang].0.to_le_bytes());
        digest.push(&(additional.len() as u64).to_le_bytes());
        for lang in additional {
            digest.push(lang.as_bytes());
            digest.push(&generations[&lang].0.to_le_bytes());
        }
    }
    Ok(Some(LanguagePlan {
        python_snapshot,
        python_token,
        epoch: resolution.resolution_epoch(),
        requests,
        generations,
        files,
        unresolved,
        digest: digest.finish(),
    }))
}

fn missing(
    store: &Arc<AnalyzerStore>,
    language: Language,
    plan: &LanguagePlan,
) -> Result<Vec<BlobKey>, StoreError> {
    #[cfg(any(test, feature = "test-support"))]
    record_completeness_check(store);
    store.missing_admitted_resolution_publication_blob_keys_at_generations(
        &plan.requests,
        &plan.generations,
        language,
        plan.epoch,
    )
}

/// Build-phase resolution publication counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolutionEnsureReport {
    pub published: usize,
    pub unchanged_complete: usize,
    pub stale_source: usize,
    pub stale_epoch: usize,
    pub statistics_refreshed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionEnsureOutcome {
    Ready(ResolutionEnsureReport),
    StillPreparing {
        completed: usize,
        total: usize,
    },
    /// missing_count sums deficits across languages. The first contributing cause
    /// in Language order wins, with plan deficits before flights within a language.
    NotPrepared {
        cause: ResolutionNotPreparedCause,
        missing_count: usize,
    },
    Cancelled,
}

type EnsureKey = (
    Option<std::path::PathBuf>,
    usize,
    Language,
    StableDigest,
    bool,
);
type Flight = super::backfill_flight::Flight<ResolutionEnsureOutcome>;
use super::backfill_flight::{
    finish as flight_finish, join as flight_join, run_to_finish as flight_run, wait as flight_wait,
};
impl super::backfill_flight::FlightOutcome for ResolutionEnsureOutcome {
    fn cancelled() -> Self {
        Self::Cancelled
    }
    fn preparing(completed: usize, total: usize) -> Self {
        Self::StillPreparing { completed, total }
    }
}
static FLIGHTS: std::sync::Mutex<Vec<(EnsureKey, std::sync::Weak<Flight>)>> =
    std::sync::Mutex::new(Vec::new());

static STATS_FLIGHTS: Mutex<Vec<(Weak<()>, Weak<Flight>)>> = Mutex::new(Vec::new());

fn wait_for_pending_stats(
    store: &Arc<AnalyzerStore>,
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    if !has_pending_stats(store) {
        return Ok(ResolutionEnsureOutcome::Ready(
            ResolutionEnsureReport::default(),
        ));
    }
    let lifetime = store.lifetime();
    let mut registry = STATS_FLIGHTS
        .lock()
        .expect("statistics flight registry poisoned");
    registry.retain(|(store, flight)| store.strong_count() > 0 && flight.strong_count() > 0);
    let existing = registry
        .iter()
        .filter(|(entry, _)| Weak::ptr_eq(entry, &lifetime))
        .filter_map(|(_, flight)| flight.upgrade())
        .find(|flight| flight_join(flight, build));
    let flight = if let Some(flight) = existing {
        flight
    } else {
        let flight: Arc<Flight> = crate::analyzer::backfill_flight::new_flight(1);
        assert!(flight_join(&flight, build));
        registry.push((lifetime, Arc::downgrade(&flight)));
        let worker = flight.clone();
        let store = store.clone();
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        let spawned = std::thread::Builder::new()
            .name("bifrost-resolution-statistics".into())
            .spawn(move || {
                let cancel = worker
                    .0
                    .lock()
                    .expect("resolution flight poisoned")
                    .flight_cancellation
                    .clone();
                flight_run(&worker, "resolution statistics flight", || {
                    context.run(|| match refresh_pending_stats(&store, &cancel)? {
                        Some(refreshed) => {
                            Ok(ResolutionEnsureOutcome::Ready(ResolutionEnsureReport {
                                statistics_refreshed: refreshed,
                                ..Default::default()
                            }))
                        }
                        None => Ok(ResolutionEnsureOutcome::Cancelled),
                    })
                });
            });
        if let Err(error) = spawned {
            flight_finish(
                &flight,
                Err(StoreError::new(format!(
                    "could not start resolution statistics ensure: {error}"
                ))),
            );
        }
        flight
    };
    drop(registry);
    flight_wait(&flight, build, wait)
}

fn active_store_language(store: &Arc<AnalyzerStore>, language: Language) -> bool {
    let id = Arc::as_ptr(store) as *const () as usize;
    let registry = FLIGHTS.lock().expect("resolution flight registry poisoned");
    registry.iter().any(|(key, weak)| {
        key.1 == id
            && key.2 == language
            && weak.upgrade().is_some_and(|flight| {
                flight
                    .0
                    .lock()
                    .expect("resolution flight poisoned")
                    .finished
                    .is_none()
            })
    })
}

fn join_unfinished(key: &EnsureKey, build: &CancellationToken) -> Option<Arc<Flight>> {
    let mut registry = FLIGHTS.lock().expect("resolution flight registry poisoned");
    registry.retain(|(_, flight)| flight.strong_count() > 0);
    registry
        .iter()
        .filter(|(candidate, _)| candidate == key)
        .filter_map(|(_, flight)| flight.upgrade())
        .find(|flight| flight_join(flight, build))
}

fn unfinished_progress(key: &EnsureKey) -> Option<(usize, usize)> {
    let registry = FLIGHTS.lock().expect("resolution flight registry poisoned");
    registry
        .iter()
        .filter(|(candidate, _)| candidate == key)
        .filter_map(|(_, flight)| flight.upgrade())
        .find_map(|flight| {
            let state = flight.0.lock().expect("resolution flight poisoned");
            state
                .finished
                .is_none()
                .then_some((state.completed, state.total))
        })
}

fn run_language(
    owned: &Arc<OwnedResolutionView>,
    language: Language,
    plan: &LanguagePlan,
    flight: &Arc<Flight>,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    #[cfg(not(any(test, feature = "test-support")))]
    use super::backfill_flight::ReservationTracker;
    use super::backfill_flight::{PipelineItem, estimate_prepared_bytes, run_bounded_pipeline};
    use crate::analyzer::store::{PersistBatchTargets, ResolutionPublicationOutcome};
    let view = owned.as_view();
    let store = view.store().expect("flight has a store");
    let cancel = flight
        .0
        .lock()
        .expect("resolution flight poisoned")
        .flight_cancellation
        .clone();
    {
        let _lock = match store.db_path() {
            Some(path) => {
                match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                    path,
                    "updating resolution producer epoch",
                    &cancel,
                ) {
                    Ok(lock) => Some(lock),
                    Err(_) if cancel.is_cancelled() => {
                        return Ok(ResolutionEnsureOutcome::Cancelled);
                    }
                    Err(error) => {
                        return Err(StoreError::new(format!(
                            "could not lock analyzer cache: {error}"
                        )));
                    }
                }
            }
            None => None,
        };
        let storage_languages: BTreeSet<_> = plan
            .requests
            .iter()
            .flat_map(|request| {
                std::iter::once(request.storage_language()).chain(
                    request
                        .possible_additional_storage_languages()
                        .iter()
                        .map(String::as_str),
                )
            })
            .collect();
        for storage_language in storage_languages {
            if cancel.is_cancelled() {
                return Ok(ResolutionEnsureOutcome::Cancelled);
            }
            if store.ensure_resolution_producer_epoch_value(
                storage_language,
                language,
                plan.epoch,
            )? {
                view.provider(language)
                    .expect("flight has a provider")
                    .resolution_epoch_rotated();
            }
        }
    }
    let keys = missing(store, language, plan)?;
    #[cfg(any(test, feature = "test-support"))]
    test_gate::run_before_witness(store);
    let witnesses: HashMap<_, _> = store.source_publications(&keys)?.into_iter().collect();
    let mut work = Vec::new();
    let mut report = ResolutionEnsureReport::default();
    for key in keys {
        match (plan.files.get(&key), witnesses.get(&key)) {
            (Some((files, source_bytes)), Some(witness))
                if plan.generations.get(&key.lang).copied() == Some(witness.generation()) =>
            {
                work.push((
                    key,
                    files.clone(),
                    witness.clone(),
                    estimate_prepared_bytes(
                        source_bytes.or_else(|| witness.source_bytes()),
                        PersistBatchTargets::PRODUCTION.max_payload_bytes,
                    ),
                ))
            }
            (Some(_), Some(witness)) => {
                if let Some(expected) = plan.generations.get(&key.lang) {
                    return Err(StoreError::stale_generation(format!(
                        "stale analyzer generation for {}: captured {}, source witness {}",
                        key.lang,
                        expected.0,
                        witness.generation().0
                    )));
                }
                report.stale_source = report.stale_source.saturating_add(1);
            }
            _ => report.stale_source = report.stale_source.saturating_add(1),
        }
    }
    #[cfg(any(test, feature = "test-support"))]
    test_gate::run(store);
    let limits = PersistBatchTargets::PRODUCTION;
    // Most resolution tables are keyed by blob id first. Lowering in blob-id
    // order makes each commit append to them. In any other order a commit
    // inserts at unrelated places and later commits rewrite the same pages.
    work.sort_unstable_by_key(|(_, _, witness, _)| witness.blob_id());
    let items = work
        .into_iter()
        .map(|(key, files, witness, bytes)| ((key, files, witness), bytes))
        .collect();
    let worker_view = Arc::clone(owned);
    #[cfg(any(test, feature = "test-support"))]
    let hook_store = Arc::clone(store);
    #[cfg(any(test, feature = "test-support"))]
    let tracker = test_gate::tracker(store);
    #[cfg(not(any(test, feature = "test-support")))]
    let tracker = ReservationTracker::default();
    let pipeline = run_bounded_pipeline(
        flight,
        items,
        limits,
        "resolution lowering",
        tracker,
        move |(key, files, witness), stop| {
            #[cfg(any(test, feature = "test-support"))]
            test_gate::run_worker(&hook_store)?;
            if stop.is_cancelled() {
                return Ok(None);
            }
            let view = worker_view.as_view();
            let Some(provider) = view.provider(language) else {
                return Ok(None);
            };
            use brokk_bifrost_core::panic_report::{PanicSubject, attribute_panics};
            for file in files {
                if stop.is_cancelled() {
                    break;
                }
                let rows = attribute_panics(PanicSubject::File(&file), || {
                    provider.prepare_resolution(
                        &file,
                        &key,
                        crate::analyzer::semantic::SemanticBudget::producer()
                            .remaining()
                            .source_bytes,
                        stop,
                    )
                })?;
                if let Some(rows) = rows {
                    return Ok(Some((witness, rows)));
                }
            }
            Ok(None)
        },
        |result: &Option<(_, PreparedResolutionRows)>| {
            result.as_ref().map_or(0, |(_, rows)| rows.payload_bytes())
        },
        |result| {
            Ok(match result {
                Some((witness, rows)) => {
                    let count = rows.logical_rows();
                    let bytes = rows.payload_bytes();
                    PipelineItem::Prepared((witness, rows), count, bytes)
                }
                None => PipelineItem::Skipped,
            })
        },
        |mut publish, cancel| {
            // Workers finish out of order; restore blob-id order within the batch.
            publish.sort_unstable_by_key(|(witness, _)| witness.blob_id());
            #[cfg(any(test, feature = "test-support"))]
            test_gate::run_publish(store, publish.len());
            let publication_guard = PublicationGuard::new(store);
            let outcomes = store.publish_prepared_resolutions(publish, cancel, limits);
            // The publisher may commit earlier batches before a later batch
            // fails, in which case it cannot return the earlier outcomes.
            mark_pending_stats(store);
            drop(publication_guard);
            for outcome in outcomes? {
                match outcome {
                    ResolutionPublicationOutcome::Published => report.published += 1,
                    ResolutionPublicationOutcome::UnchangedComplete => {
                        report.unchanged_complete += 1
                    }
                    ResolutionPublicationOutcome::StaleSource => report.stale_source += 1,
                    ResolutionPublicationOutcome::StaleEpoch => report.stale_epoch += 1,
                    ResolutionPublicationOutcome::CandidateBuildActive => {
                        return Err(StoreError::candidate_build_active());
                    }
                    ResolutionPublicationOutcome::Cancelled => {
                        return Ok(Some(ResolutionEnsureOutcome::Cancelled));
                    }
                }
            }
            Ok(None)
        },
    )?;
    if let Some(outcome) = pipeline {
        return Ok(outcome);
    }
    if report.published > 0 {
        #[cfg(any(test, feature = "test-support"))]
        test_refresh_gate::run(store);
        if cancel.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        match refresh_pending_stats(store, &cancel) {
            Ok(Some(refreshed)) => report.statistics_refreshed |= refreshed,
            Ok(None) => return Ok(ResolutionEnsureOutcome::Cancelled),
            Err(error) => {
                eprintln!("bifrost: resolution planner-statistics refresh failed: {error}")
            }
        }
    }
    if cancel.is_cancelled() {
        return Ok(ResolutionEnsureOutcome::Cancelled);
    }
    let plan_current = || {
        let Some(snapshot) = &plan.python_snapshot else {
            return true;
        };
        let selected = view.selected_snapshots(language);
        if selected
            .as_ref()
            .and_then(|snapshots| snapshots.get("python"))
            != Some(snapshot)
        {
            return false;
        }
        view.python_runtime_cache()
            .and_then(|cache| cache.pending_python_runtime_token(snapshot))
            == plan.python_token
    };
    if !plan_current() || view.python_runtime_retired(language) {
        return Ok(ResolutionEnsureOutcome::NotPrepared {
            cause: ResolutionNotPreparedCause::new(
                language,
                ResolutionNotPreparedSite::PlanInvalidated,
            ),
            missing_count: 1,
        });
    }
    let mut remaining = missing(store, language, plan)?.len();
    let mut ready = remaining == 0 && view.context_ready(store, language, plan.epoch, &cancel)?;
    // A post-ensure refusal whose cause the row and context counts cannot show.
    let mut refusal = None;
    if plan.unresolved == 0 && remaining == 0 {
        let provider = view.provider(language).expect("flight has a provider");
        if cancel.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        if !ready {
            let _guard = EnsureGuard::enter();
            let outcome = provider.ensure_resolution_context(store, &cancel)?;
            if !plan_current() {
                return Ok(ResolutionEnsureOutcome::NotPrepared {
                    cause: ResolutionNotPreparedCause::new(
                        language,
                        ResolutionNotPreparedSite::PlanChangedAfterEnsure,
                    ),
                    missing_count: 1,
                });
            }
            match outcome {
                ResolutionContextEnsureOutcome::Ready => {
                    remaining = missing(store, language, plan)?.len();
                    // Never probe a runtime already seen retired, and remember
                    // that observation: recovery can clear it before the refusal.
                    let retired_before = remaining == 0 && view.python_runtime_retired(language);
                    let provider_ready = remaining == 0
                        && !retired_before
                        && provider.resolution_context_ready(store, plan.epoch, &cancel)?;
                    if cancel.is_cancelled() {
                        return Ok(ResolutionEnsureOutcome::Cancelled);
                    }
                    ready = provider_ready && plan_current();
                    // Name a refusal the row and context counts cannot show,
                    // whatever the probe returned. A failed final comparison
                    // stays a plan change even if a re-read would pass.
                    let plan_changed = provider_ready && !ready;
                    if !ready && remaining == 0 {
                        if retired_before || view.python_runtime_retired(language) {
                            refusal = Some(ResolutionNotPreparedSite::PlanInvalidated);
                        } else if plan_changed || !plan_current() {
                            refusal = Some(ResolutionNotPreparedSite::PlanChangedAfterEnsure);
                        }
                    }
                    if ready
                        && let (Some(cache), Some(snapshot), Some(token)) = (
                            view.python_runtime_cache(),
                            plan.python_snapshot.as_ref(),
                            plan.python_token,
                        )
                        && !cache.complete_deferred_python_runtime(snapshot, token)
                    {
                        return Ok(ResolutionEnsureOutcome::NotPrepared {
                            cause: ResolutionNotPreparedCause::new(
                                language,
                                ResolutionNotPreparedSite::DeferredCompletionRefused,
                            ),
                            missing_count: 1,
                        });
                    }
                }
                ResolutionContextEnsureOutcome::Failed(detail) => {
                    if let (Some(cache), Some(snapshot), Some(token)) = (
                        view.python_runtime_cache(),
                        plan.python_snapshot.as_ref(),
                        plan.python_token,
                    ) {
                        cache.retire_deferred_python_runtime(snapshot, token);
                    }
                    return Ok(ResolutionEnsureOutcome::NotPrepared {
                        cause: ResolutionNotPreparedCause {
                            detail: Some(detail.into()),
                            ..ResolutionNotPreparedCause::new(
                                language,
                                ResolutionNotPreparedSite::ProviderFailed,
                            )
                        },
                        missing_count: 1,
                    });
                }
                ResolutionContextEnsureOutcome::Cancelled => {
                    return Ok(ResolutionEnsureOutcome::Cancelled);
                }
                ResolutionContextEnsureOutcome::NotPrepared(site) => {
                    return Ok(ResolutionEnsureOutcome::NotPrepared {
                        cause: ResolutionNotPreparedCause::new(language, site),
                        missing_count: 1,
                    });
                }
            }
        }
    }
    if cancel.is_cancelled() {
        return Ok(ResolutionEnsureOutcome::Cancelled);
    }
    if ready {
        Ok(ResolutionEnsureOutcome::Ready(report))
    } else {
        Ok(ResolutionEnsureOutcome::NotPrepared {
            cause: ResolutionNotPreparedCause::new(
                language,
                refusal.unwrap_or_else(|| deficit_site(plan.unresolved, remaining)),
            ),
            missing_count: remaining.max(1),
        })
    }
}

fn deficit_site(unresolved: usize, missing_rows: usize) -> ResolutionNotPreparedSite {
    if unresolved > 0 {
        ResolutionNotPreparedSite::UnresolvedPlanKeys
    } else if missing_rows > 0 {
        ResolutionNotPreparedSite::MissingRows
    } else {
        ResolutionNotPreparedSite::ContextUnready
    }
}

fn languages_sorted(languages: &[Language]) -> Vec<Language> {
    let mut languages = languages.to_vec();
    languages.sort();
    languages.dedup();
    languages
}

fn unsupported_file_count(view: &ResolutionView, language: Language) -> usize {
    let ResolutionView::Workspace(WorkspaceAnalyzer::Multi(multi)) = view else {
        return 0;
    };
    multi.delegates().get(&language).map_or(0, |delegate| {
        delegate
            .program_semantics_provider()
            .indexed_files_for_semantic_ir()
            .len()
    })
}

fn verify_resolution_view(
    view: &ResolutionView,
    languages: &[Language],
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    let cancel = build.combined_with(wait);
    if cancel.is_cancelled() {
        return Ok(ResolutionEnsureOutcome::Cancelled);
    }
    let _attribution = crate::analyzer::i_analyzer::ReadAttribution::for_build_phase().install();
    let Some(store) = view.store() else {
        return Ok(ResolutionEnsureOutcome::Ready(
            ResolutionEnsureReport::default(),
        ));
    };
    let sorted = languages_sorted(languages);
    #[cfg(test)]
    observe_warm_ready_view(view);
    if warm_ready(view, store, &sorted, &cancel) {
        return Ok(ResolutionEnsureOutcome::Ready(
            ResolutionEnsureReport::default(),
        ));
    }
    const STABILIZATION_ATTEMPTS: usize = 16;
    let mut last_stamps = (None, None);
    let mut held_build_lock = false;
    for attempt in 0..STABILIZATION_ATTEMPTS {
        if build.is_cancelled() || wait.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        // A scan that observed an unstable store was interleaved with a
        // publication. Wait for that writer instead of racing it through the
        // remaining attempts: every build-phase writer (a workspace build or
        // update, resolution or semantic IR publication, planner-statistics
        // refresh, and cache collection) holds the analyzer build lock while
        // it writes, and a long one can outlast every quick rescan. The first
        // attempt stays lock-free because a stable store needs no wait.
        //
        // The lock is not reentrant (each acquisition opens its own handle),
        // so this assumes no caller of this verification already holds it. The
        // workspace build is the only long holder, and it does not ensure
        // resolution inside its hold. An unrelated holder, such as a cold
        // build in another worktree sharing the cache, can delay an unstable
        // retry; the wait observes both cancellation tokens and is reported as
        // a build-lock phase.
        let _stability = if attempt == 0 {
            None
        } else {
            match store.db_path() {
                Some(path) => {
                    let lock_wait = wait.combined_with_observing_self(build);
                    match brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire_cancellable(
                        path,
                        "verifying resolution publication state",
                        &lock_wait,
                    ) {
                        Ok(lock) => {
                            held_build_lock = true;
                            Some(lock)
                        }
                        Err(_) if wait.is_cancelled() || build.is_cancelled() => {
                            return Ok(ResolutionEnsureOutcome::Cancelled);
                        }
                        Err(error) => {
                            return Err(StoreError::new(format!(
                                "could not lock the analyzer cache while verifying resolution: {error}"
                            )));
                        }
                    }
                }
                None => None,
            }
        };
        let start_witness = store.publication_commit_witness();
        let probes_before = sorted
            .iter()
            .map(|&language| capture_warm_probe(view, store, language))
            .collect::<Vec<_>>();
        let mut missing_count = 0usize;
        let mut first = None;
        let mut certified = 0usize;
        let mut preparing = (0usize, 0usize);
        let mut still_preparing = false;
        for &language in &sorted {
            if build.is_cancelled() || wait.is_cancelled() {
                return Ok(ResolutionEnsureOutcome::Cancelled);
            }
            if let Some(plan) = language_plan(view, store, language)? {
                let ready = view.context_ready(store, language, plan.epoch, &cancel)?;
                if cancel.is_cancelled() {
                    return Ok(ResolutionEnsureOutcome::Cancelled);
                }
                let rows = missing(store, language, &plan)?.len();
                let missing = plan
                    .unresolved
                    .saturating_add(rows)
                    .saturating_add(usize::from(!ready));
                missing_count = missing_count.saturating_add(missing);
                if missing > 0 {
                    let site = deficit_site(plan.unresolved, rows);
                    first.get_or_insert(ResolutionNotPreparedCause::new(language, site));
                } else {
                    let key = (
                        view.path(),
                        Arc::as_ptr(store) as *const () as usize,
                        language,
                        plan.digest,
                        brokk_bifrost_core::analyzer::carried_context::has_candidate_publication(),
                    );
                    if let Some((completed, total)) = unfinished_progress(&key) {
                        still_preparing = true;
                        preparing.0 += completed;
                        preparing.1 += total;
                    }
                }
                certified += 1;
            } else {
                let count = unsupported_file_count(view, language);
                if count > 0 {
                    first.get_or_insert(ResolutionNotPreparedCause::new(
                        language,
                        ResolutionNotPreparedSite::UnsupportedFiles,
                    ));
                }
                missing_count = missing_count.saturating_add(count);
            }
        }
        if build.is_cancelled() || wait.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        if missing_count == 0 && still_preparing {
            return Ok(ResolutionEnsureOutcome::StillPreparing {
                completed: preparing.0,
                total: preparing.1,
            });
        }
        #[cfg(any(test, feature = "test-support"))]
        test_verify_gate::run(store);
        if build.is_cancelled() || wait.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        let end_witness = store.publication_commit_witness();
        last_stamps = (
            start_witness.and_then(|witness| witness.quiescent_stamp),
            end_witness.and_then(|witness| witness.quiescent_stamp),
        );
        let unchanged = start_witness.is_some() && start_witness == end_witness;
        // A publisher that holds the persistent-store build lock leaves the
        // store's write epoch odd, so matching non-quiescent witnesses do not
        // prove the publication finished. The first attempt therefore accepts
        // only a quiescent witness. Later attempts already waited on that
        // build lock above, so an unchanged witness is proof enough then; a
        // non-quiescent witness still never admits the result to the verified
        // cache.
        let stable = if attempt == 0 {
            unchanged
                && end_witness
                    .and_then(|witness| witness.quiescent_stamp)
                    .is_some()
        } else {
            unchanged
        };
        if certified == 0 || stable {
            if missing_count > 0 {
                return Ok(ResolutionEnsureOutcome::NotPrepared {
                    missing_count,
                    cause: first.expect("verification deficit has a cause"),
                });
            }
            if let Some(stamp) = end_witness
                .and_then(|witness| witness.quiescent_stamp)
                .filter(|_| certified > 0 && certified == sorted.len())
            {
                cache_verified(view, store, &sorted, stamp, &probes_before);
            }
            return Ok(ResolutionEnsureOutcome::Ready(
                ResolutionEnsureReport::default(),
            ));
        }
        std::thread::yield_now();
    }
    let coverage = if held_build_lock {
        "every attempt after the first held the analyzer cache build lock, so a writer that \
         bypasses it moved the store"
    } else {
        "the retries ran without the analyzer cache build lock (ephemeral store), so a \
         concurrent writer moved the store"
    };
    Err(StoreError::new(format!(
        "resolution publication state did not stabilize during verification in \
         {STABILIZATION_ATTEMPTS} attempts; the last scan observed start stamp {:?} and end \
         stamp {:?}; {coverage}",
        last_stamps.0, last_stamps.1,
    )))
}

fn ensure_resolution_view(
    view: &ResolutionView,
    languages: &[Language],
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    let _guard = EnsureGuard::enter();
    let _attribution = crate::analyzer::i_analyzer::ReadAttribution::for_build_phase().install();
    if build.is_cancelled() {
        return Ok(ResolutionEnsureOutcome::Cancelled);
    }
    let Some(store) = view.store() else {
        return Ok(ResolutionEnsureOutcome::Ready(
            ResolutionEnsureReport::default(),
        ));
    };
    let sorted = languages_sorted(languages);
    let mut report = ResolutionEnsureReport::default();
    if has_pending_stats(store)
        && !sorted
            .iter()
            .any(|&language| active_store_language(store, language))
    {
        match wait_for_pending_stats(store, build, wait)? {
            ResolutionEnsureOutcome::Ready(extra) => {
                report.statistics_refreshed |= extra.statistics_refreshed
            }
            other => return Ok(other),
        }
    }
    let check_cancel = build.combined_with(wait);
    #[cfg(test)]
    observe_warm_ready_view(view);
    if warm_ready(view, store, &sorted, &check_cancel) {
        return Ok(ResolutionEnsureOutcome::Ready(report));
    }
    let mut flights = Vec::new();
    let mut first = None;
    let mut unresolved = 0usize;
    for language in sorted {
        if build.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        let Some(plan) = language_plan(view, store, language)? else {
            let count = unsupported_file_count(view, language);
            if count > 0 {
                first.get_or_insert(ResolutionNotPreparedCause::new(
                    language,
                    ResolutionNotPreparedSite::UnsupportedFiles,
                ));
            }
            unresolved = unresolved.saturating_add(count);
            continue;
        };
        if plan.unresolved > 0 {
            first.get_or_insert(ResolutionNotPreparedCause::new(
                language,
                ResolutionNotPreparedSite::UnresolvedPlanKeys,
            ));
        }
        unresolved = unresolved.saturating_add(plan.unresolved);
        let key = (
            view.path(),
            Arc::as_ptr(store) as *const () as usize,
            language,
            plan.digest,
            brokk_bifrost_core::analyzer::carried_context::has_candidate_publication(),
        );
        if let Some(flight) = join_unfinished(&key, build) {
            flights.push(flight);
            continue;
        }
        let (ready, pending_count) = if wait.is_cancelled() {
            (false, plan.requests.len().max(1))
        } else {
            let keys = missing(store, language, &plan)?;
            let ready = keys.is_empty()
                && view.context_ready(store, language, plan.epoch, &check_cancel)?;
            (ready, keys.len().max(1))
        };
        if build.is_cancelled() {
            return Ok(ResolutionEnsureOutcome::Cancelled);
        }
        if !wait.is_cancelled() && ready {
            // A flight can publish between the first registry check and the
            // missing query. Join it so readiness follows its statistics refresh.
            if let Some(flight) = join_unfinished(&key, build) {
                flights.push(flight);
            }
            continue;
        }
        let mut registry = FLIGHTS.lock().expect("resolution flight registry poisoned");
        registry.retain(|(_, flight)| flight.strong_count() > 0);
        let existing = registry
            .iter()
            .filter(|(candidate, _)| *candidate == key)
            .filter_map(|(_, flight)| flight.upgrade())
            .find(|flight| flight_join(flight, build));
        let flight = if let Some(flight) = existing {
            flight
        } else {
            // A cancelled worker can still be finishing a committed write.
            // Keep it visible to verification until it has actually stopped.
            registry.retain(|(candidate, old)| {
                *candidate != key
                    || old.upgrade().is_some_and(|flight| {
                        flight
                            .0
                            .lock()
                            .expect("resolution flight poisoned")
                            .finished
                            .is_none()
                    })
            });
            let flight = super::backfill_flight::new_flight(pending_count);
            assert!(flight_join(&flight, build));
            registry.push((key, Arc::downgrade(&flight)));
            let worker_flight = flight.clone();
            let owned = Arc::new(view.for_worker());
            let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            let spawned = std::thread::Builder::new()
                .name("bifrost-resolution-ensure".into())
                .spawn(move || {
                    flight_run(&worker_flight, "resolution ensure", || {
                        context.run(|| {
                            let _attribution =
                                crate::analyzer::i_analyzer::ReadAttribution::for_build_phase()
                                    .install();
                            loop {
                                match run_language(&owned, language, &plan, &worker_flight) {
                                    Err(error)
                                        if error.is_candidate_build_active()
                                            && !brokk_bifrost_core::analyzer::carried_context::has_candidate_publication() =>
                                    {
                                        let view = owned.as_view();
                                        let Some(store) = view.store() else {
                                            break Err(error);
                                        };
                                        if !super::backfill_flight::wait_out_active_candidate_build(
                                            store,
                                            &worker_flight,
                                        ) {
                                            break Ok(ResolutionEnsureOutcome::Cancelled);
                                        }
                                        super::backfill_flight::restart_progress(&worker_flight);
                                    }
                                    other => break other,
                                }
                            }
                        })
                    });
                });
            if let Err(error) = spawned {
                flight_finish(
                    &flight,
                    Err(StoreError::new(format!(
                        "could not start resolution ensure: {error}"
                    ))),
                );
            }
            flight
        };
        drop(registry);
        flights.push(flight);
    }
    let mut preparing = (0usize, 0usize);
    let mut still_preparing = false;
    for flight in flights {
        #[cfg(any(test, feature = "test-support"))]
        test_gate::run_before_wait(store, wait);
        match flight_wait(&flight, build, wait)? {
            ResolutionEnsureOutcome::Ready(extra) => {
                report.published += extra.published;
                report.unchanged_complete += extra.unchanged_complete;
                report.stale_source += extra.stale_source;
                report.stale_epoch += extra.stale_epoch;
                report.statistics_refreshed |= extra.statistics_refreshed;
            }
            ResolutionEnsureOutcome::NotPrepared {
                missing_count,
                cause,
            } => {
                // Plans were counted before waiting. Keep the earliest language,
                // with plan deficits taking precedence within that language.
                if first
                    .as_ref()
                    .is_none_or(|prior| cause.language < prior.language)
                {
                    first = Some(cause);
                }
                unresolved = unresolved.saturating_add(missing_count)
            }
            ResolutionEnsureOutcome::StillPreparing { completed, total } => {
                still_preparing = true;
                preparing.0 += completed;
                preparing.1 += total;
            }
            ResolutionEnsureOutcome::Cancelled => return Ok(ResolutionEnsureOutcome::Cancelled),
        }
    }
    if still_preparing {
        return Ok(ResolutionEnsureOutcome::StillPreparing {
            completed: preparing.0,
            total: preparing.1,
        });
    }
    if unresolved > 0 {
        return Ok(ResolutionEnsureOutcome::NotPrepared {
            missing_count: unresolved,
            cause: first.expect("resolution deficit has a cause"),
        });
    }
    for _ in 0..16 {
        if !has_pending_stats(store) {
            break;
        }
        match wait_for_pending_stats(store, build, wait)? {
            ResolutionEnsureOutcome::Ready(extra) => {
                report.statistics_refreshed |= extra.statistics_refreshed
            }
            other => return Ok(other),
        }
    }
    if has_pending_stats(store) {
        return Err(StoreError::new("resolution statistics did not stabilize"));
    }
    match verify_resolution_view(view, languages, build, wait)? {
        ResolutionEnsureOutcome::Ready(_) => Ok(ResolutionEnsureOutcome::Ready(report)),
        other => Ok(other),
    }
}

pub(crate) fn verify_resolution_for_languages(
    workspace: &WorkspaceAnalyzer,
    languages: &[Language],
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    let registered = match workspace {
        WorkspaceAnalyzer::Multi(multi) => multi.tier_query_contexts(),
        WorkspaceAnalyzer::Empty(_) => Vec::new(),
    };
    let _tier_attribution = crate::analyzer::i_analyzer::install_tier_attribution(&registered);
    verify_resolution_view(
        &ResolutionView::Workspace(workspace),
        languages,
        build,
        wait,
    )
}

pub(crate) fn ensure_resolution_for_languages(
    workspace: &WorkspaceAnalyzer,
    languages: &[Language],
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    let registered = match workspace {
        WorkspaceAnalyzer::Multi(multi) => multi.tier_query_contexts(),
        WorkspaceAnalyzer::Empty(_) => Vec::new(),
    };
    let _tier_attribution = crate::analyzer::i_analyzer::install_tier_attribution(&registered);
    ensure_resolution_view(
        &ResolutionView::Workspace(workspace),
        languages,
        build,
        wait,
    )
}

#[doc(hidden)]
pub fn ensure_standalone_resolution(
    language: Language,
    provider: Arc<dyn ResolutionBackfillProvider>,
    build: &CancellationToken,
    wait: &CancellationToken,
) -> Result<ResolutionEnsureOutcome, StoreError> {
    let _tier_attribution = crate::analyzer::i_analyzer::install_tier_attribution(&[]);
    let read_only = !provider.can_write();
    let view = ResolutionView::Standalone {
        language,
        provider,
        #[cfg(test)]
        runtime_cache: None,
    };
    if read_only {
        verify_resolution_view(&view, &[language], build, wait)
    } else {
        ensure_resolution_view(&view, &[language], build, wait)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_site_labels_are_unique_snake_case() {
        let mut labels = std::collections::HashSet::new();
        for site in ResolutionNotPreparedSite::ALL {
            let label = site.label();
            assert!(labels.insert(label), "{label}");
            assert!(
                label
                    .split('_')
                    .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase())),
                "{label}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21227: post-ensure Python runtime retirement or plan change must keep PlanInvalidated or PlanChangedAfterEnsure instead of context_unready"
    )]
    fn python_post_ensure_plan_changes_preserve_refusal_site() {
        use crate::analyzer::semantic_model::runtime::SemanticModelRuntimeCache;
        use crate::analyzer::store::{
            WorkspaceId, WorkspaceSnapshotId, python_runtime::PythonRuntimeProviderPublication,
        };
        use brokk_bifrost_store_api::python_runtime::PythonRuntimeAcquisitionId;
        use std::sync::atomic::AtomicBool;

        struct PythonProvider {
            store: Arc<AnalyzerStore>,
            publication: PythonRuntimeProviderPublication,
            cache: Arc<SemanticModelRuntimeCache>,
            mode: Mode,
            ensured: AtomicBool,
            rechecked: AtomicBool,
        }
        #[derive(Clone, Copy, PartialEq)]
        enum Mode {
            RetireDuringEnsure,
            RetireDuringProbe,
            ArmDuringProbe,
            ArmDuringFailingProbe,
        }
        impl PythonProvider {
            fn arm_and_retire(&self) {
                self.cache
                    .arm_deferred_python_runtime(self.publication.clone());
                let snapshot = &self.publication.snapshot;
                let token = self.cache.pending_python_runtime_token(snapshot).unwrap();
                assert!(self.cache.retire_deferred_python_runtime(snapshot, token));
                assert!(self.cache.pending_runtime_recovery().is_some());
            }
        }
        impl ResolutionBackfillProvider for PythonProvider {
            fn indexed_files(&self) -> Vec<ProjectFile> {
                Vec::new()
            }

            fn selected_blob_key(&self, _file: &ProjectFile) -> SelectedBlobKey {
                SelectedBlobKey::Unresolved
            }

            fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots> {
                let mut snapshots = crate::analyzer::store::WorkspaceSnapshots::default();
                snapshots.insert("python".into(), self.publication.snapshot.clone());
                Arc::new(snapshots)
            }

            fn store(&self) -> &Arc<AnalyzerStore> {
                &self.store
            }

            fn can_write(&self) -> bool {
                true
            }

            fn resolution_epoch(&self) -> &'static str {
                "python-plan-test"
            }

            fn warm_view_identity(
                &self,
            ) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)> {
                None
            }

            fn possible_projections(&self, _file: &ProjectFile) -> &'static [&'static str] {
                &[]
            }

            fn prepare_resolution(
                &self,
                _file: &ProjectFile,
                _key: &BlobKey,
                _max_source_bytes: usize,
                _cancellation: &CancellationToken,
            ) -> Result<Option<PreparedResolutionRows>, StoreError> {
                Ok(None)
            }

            fn ensure_resolution_context(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &CancellationToken,
            ) -> Result<ResolutionContextEnsureOutcome, StoreError> {
                assert!(!self.ensured.swap(true, Ordering::SeqCst));
                if self.mode == Mode::RetireDuringEnsure {
                    self.arm_and_retire();
                }
                Ok(ResolutionContextEnsureOutcome::Ready)
            }
            fn resolution_context_ready(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &str,
                _: &CancellationToken,
            ) -> Result<bool, StoreError> {
                if !self.ensured.load(Ordering::SeqCst) {
                    return Ok(false);
                }
                self.rechecked.store(true, Ordering::SeqCst);
                match self.mode {
                    // A visible retirement must skip this fallible probe, so an
                    // error here cannot hide the refusal cause.
                    Mode::RetireDuringEnsure => Err(StoreError::new("probed a retired runtime")),
                    Mode::RetireDuringProbe => {
                        self.arm_and_retire();
                        Ok(false)
                    }
                    Mode::ArmDuringProbe | Mode::ArmDuringFailingProbe => {
                        // Change the plan only after the first post-ensure currency check.
                        self.cache
                            .arm_deferred_python_runtime(self.publication.clone());
                        Ok(self.mode == Mode::ArmDuringProbe)
                    }
                }
            }
        }

        for (mode, site) in [
            (
                Mode::RetireDuringEnsure,
                ResolutionNotPreparedSite::PlanInvalidated,
            ),
            (
                Mode::RetireDuringProbe,
                ResolutionNotPreparedSite::PlanInvalidated,
            ),
            (
                Mode::ArmDuringProbe,
                ResolutionNotPreparedSite::PlanChangedAfterEnsure,
            ),
            (
                Mode::ArmDuringFailingProbe,
                ResolutionNotPreparedSite::PlanChangedAfterEnsure,
            ),
        ] {
            let provider = Arc::new(PythonProvider {
                store: Arc::new(
                    crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap(),
                ),
                publication: PythonRuntimeProviderPublication {
                    snapshot: WorkspaceSnapshotId {
                        workspace_id: WorkspaceId("a".repeat(64)),
                        lang: "python".into(),
                        generation: GenerationId::from_persisted(0),
                        revision: 1,
                    },
                    acquisition_id: PythonRuntimeAcquisitionId::from_raw(1),
                    evidence_digest: [1; 32],
                },
                cache: Arc::new(SemanticModelRuntimeCache::default()),
                mode,
                ensured: AtomicBool::new(false),
                rechecked: AtomicBool::new(false),
            });
            let language = Language::Python;
            let owned = Arc::new(OwnedResolutionView::Standalone {
                language,
                provider: provider.clone(),
                runtime_cache: Some(Arc::clone(&provider.cache)),
            });
            let plan = language_plan(&owned.as_view(), &provider.store, language)
                .unwrap()
                .unwrap();
            let flight = crate::analyzer::backfill_flight::new_flight(1);
            let outcome = run_language(&owned, language, &plan, &flight).unwrap();
            assert_eq!(
                outcome,
                ResolutionEnsureOutcome::NotPrepared {
                    cause: ResolutionNotPreparedCause::new(language, site),
                    missing_count: 1
                }
            );
            assert_eq!(
                provider.rechecked.load(Ordering::SeqCst),
                mode != Mode::RetireDuringEnsure
            );
        }
    }

    #[test]
    fn rust_snapshot_revisions_have_independent_resolution_flights() {
        use std::sync::{Condvar, atomic::AtomicBool, mpsc};
        struct RevisionProvider {
            store: Arc<AnalyzerStore>,
            revision: i64,
            started: mpsc::Sender<i64>,
            gate: Arc<(Mutex<bool>, Condvar)>,
            ready: AtomicBool,
            include_blob: AtomicBool,
        }
        impl ResolutionBackfillProvider for RevisionProvider {
            fn indexed_files(&self) -> Vec<ProjectFile> {
                if self.include_blob.load(Ordering::SeqCst) {
                    vec![ProjectFile::new(std::env::temp_dir(), "same.rs")]
                } else {
                    Vec::new()
                }
            }
            fn selected_blob_key(&self, _: &ProjectFile) -> SelectedBlobKey {
                SelectedBlobKey::Persisted {
                    key: BlobKey::unvaried(git2::Oid::zero(), "rust"),
                    source_bytes: Some(5),
                }
            }
            fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots> {
                let mut snapshots = crate::analyzer::store::WorkspaceSnapshots::default();
                snapshots.insert(
                    "rust".into(),
                    crate::analyzer::store::WorkspaceSnapshotId {
                        workspace_id: crate::analyzer::store::WorkspaceId("same-workspace".into()),
                        lang: "rust".into(),
                        generation: GenerationId::from_persisted(1),
                        revision: self.revision,
                    },
                );
                Arc::new(snapshots)
            }
            fn store(&self) -> &Arc<AnalyzerStore> {
                &self.store
            }
            fn can_write(&self) -> bool {
                true
            }
            fn resolution_epoch(&self) -> &'static str {
                "rust-revision-flight-test"
            }
            fn warm_view_identity(
                &self,
            ) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)> {
                None
            }
            fn resolution_context_ready(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &str,
                _: &CancellationToken,
            ) -> Result<bool, StoreError> {
                Ok(self.ready.load(Ordering::SeqCst))
            }
            fn ensure_resolution_context(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &CancellationToken,
            ) -> Result<ResolutionContextEnsureOutcome, StoreError> {
                self.started.send(self.revision).unwrap();
                let mut released = self.gate.0.lock().unwrap();
                while !*released {
                    released = self.gate.1.wait(released).unwrap();
                }
                self.ready.store(true, Ordering::SeqCst);
                Ok(ResolutionContextEnsureOutcome::Ready)
            }
            fn possible_projections(&self, _: &ProjectFile) -> &'static [&'static str] {
                &[]
            }
            fn prepare_resolution(
                &self,
                _: &ProjectFile,
                _: &BlobKey,
                _: usize,
                _: &CancellationToken,
            ) -> Result<Option<PreparedResolutionRows>, StoreError> {
                unreachable!()
            }
        }
        let store: Arc<AnalyzerStore> =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (started, received) = mpsc::channel();
        let make = |revision| {
            Arc::new(RevisionProvider {
                store: store.clone(),
                revision,
                started: started.clone(),
                gate: gate.clone(),
                ready: AtomicBool::new(false),
                include_blob: AtomicBool::new(true),
            })
        };
        let old = make(1);
        let new = make(2);
        let old_view = ResolutionView::Standalone {
            language: Language::Rust,
            provider: old.clone(),
            runtime_cache: None,
        };
        let new_view = ResolutionView::Standalone {
            language: Language::Rust,
            provider: new.clone(),
            runtime_cache: None,
        };
        let old_plan = language_plan(&old_view, &store, Language::Rust)
            .unwrap()
            .unwrap();
        let new_plan = language_plan(&new_view, &store, Language::Rust)
            .unwrap()
            .unwrap();
        assert_eq!(old_plan.requests.len(), 1);
        assert_eq!(old_plan.requests[0].key(), new_plan.requests[0].key());
        assert_eq!(old_plan.generations, new_plan.generations);
        assert_ne!(old_plan.digest, new_plan.digest);
        // The flight phase is summary-only so both workers can be held at the
        // context seam without publishing a synthetic blob.
        old.include_blob.store(false, Ordering::SeqCst);
        new.include_blob.store(false, Ordering::SeqCst);
        let run = |provider: Arc<RevisionProvider>| {
            std::thread::spawn(move || {
                ensure_standalone_resolution(
                    Language::Rust,
                    provider,
                    &CancellationToken::new(),
                    &CancellationToken::new(),
                )
            })
        };
        let first = run(old.clone());
        assert_eq!(
            received
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap(),
            1
        );
        let same_revision = run(old);
        let second = run(new);
        let observed = received.recv_timeout(std::time::Duration::from_secs(10));
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        let first_result = first.join().unwrap().unwrap();
        let same_result = same_revision.join().unwrap().unwrap();
        let second_result = second.join().unwrap().unwrap();
        assert_eq!(
            observed.unwrap(),
            2,
            "new revision must start a separate flight"
        );
        assert!(
            received.try_recv().is_err(),
            "same revision must not start a second flight"
        );
        assert!(
            matches!(first_result, ResolutionEnsureOutcome::Ready(_)),
            "{first_result:?}"
        );
        assert!(
            matches!(same_result, ResolutionEnsureOutcome::Ready(_)),
            "{same_result:?}"
        );
        assert!(
            matches!(second_result, ResolutionEnsureOutcome::Ready(_)),
            "{second_result:?}"
        );
    }

    struct EmptyResolutionProvider {
        store: Arc<AnalyzerStore>,
    }

    impl ResolutionBackfillProvider for EmptyResolutionProvider {
        fn indexed_files(&self) -> Vec<ProjectFile> {
            Vec::new()
        }

        fn selected_blob_key(&self, _file: &ProjectFile) -> SelectedBlobKey {
            SelectedBlobKey::Unresolved
        }

        fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots> {
            Arc::new(crate::analyzer::store::WorkspaceSnapshots::default())
        }

        fn store(&self) -> &Arc<AnalyzerStore> {
            &self.store
        }

        fn can_write(&self) -> bool {
            false
        }

        fn resolution_epoch(&self) -> &'static str {
            "resolution-verification-wait-test"
        }

        fn warm_view_identity(
            &self,
        ) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)> {
            None
        }

        fn possible_projections(&self, _file: &ProjectFile) -> &'static [&'static str] {
            &[]
        }

        fn prepare_resolution(
            &self,
            _file: &ProjectFile,
            _key: &BlobKey,
            _max_source_bytes: usize,
            _cancellation: &CancellationToken,
        ) -> Result<Option<PreparedResolutionRows>, StoreError> {
            Ok(None)
        }
    }

    #[test]
    fn resolution_verification_retries_transient_missing_during_publication() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct Transient {
            inner: EmptyResolutionProvider,
            calls: AtomicUsize,
        }
        impl ResolutionBackfillProvider for Transient {
            fn indexed_files(&self) -> Vec<ProjectFile> {
                self.inner.indexed_files()
            }
            fn selected_blob_key(&self, file: &ProjectFile) -> SelectedBlobKey {
                self.inner.selected_blob_key(file)
            }
            fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots> {
                self.inner.selected_snapshots()
            }
            fn store(&self) -> &Arc<AnalyzerStore> {
                &self.inner.store
            }
            fn can_write(&self) -> bool {
                false
            }
            fn resolution_epoch(&self) -> &'static str {
                "transient-readiness-test"
            }
            fn warm_view_identity(
                &self,
            ) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)> {
                None
            }
            fn resolution_context_ready(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &str,
                _: &CancellationToken,
            ) -> Result<bool, StoreError> {
                Ok(self.calls.fetch_add(1, Ordering::SeqCst) > 0)
            }
            fn possible_projections(&self, _: &ProjectFile) -> &'static [&'static str] {
                &[]
            }
            fn prepare_resolution(
                &self,
                _: &ProjectFile,
                _: &BlobKey,
                _: usize,
                _: &CancellationToken,
            ) -> Result<Option<PreparedResolutionRows>, StoreError> {
                unreachable!()
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let store: Arc<AnalyzerStore> = Arc::new(
            crate::analyzer::store::ConcreteAnalyzerStore::open_persistent(
                &directory.path().join("store.sqlite"),
            )
            .unwrap(),
        );
        let provider = Arc::new(Transient {
            inner: EmptyResolutionProvider {
                store: Arc::clone(&store),
            },
            calls: AtomicUsize::new(0),
        });
        let published = Arc::new(AtomicBool::new(false));
        let writer_store = Arc::clone(&store);
        let writer_published = Arc::clone(&published);
        let _gate = test_verify_gate::pause(&store, move || {
            if !writer_published.swap(true, Ordering::SeqCst) {
                crate::analyzer::store::concrete_store_for_test(writer_store.as_ref())
                    .conn
                    .execute_fixture(|conn| {
                        conn.execute(
                            "UPDATE resolution_producer_epochs SET producer_epoch=producer_epoch",
                            [],
                        )
                        .unwrap();
                    });
            }
        });
        let token = CancellationToken::new();
        let outcome =
            ensure_standalone_resolution(Language::Java, provider.clone(), &token, &token).unwrap();
        assert!(
            matches!(outcome, ResolutionEnsureOutcome::Ready(_)),
            "{outcome:?}"
        );
        assert!(published.load(Ordering::SeqCst));
        assert!(provider.calls.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19245: read-only resolution verification ran out of retries instead of waiting for an in-flight publication"
    )]
    fn resolution_verification_waits_for_a_concurrent_publisher() {
        use crate::analyzer::store::ConcreteAnalyzerStore;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("temporary store directory");
        let store: Arc<AnalyzerStore> = Arc::new(
            ConcreteAnalyzerStore::open_persistent(&dir.path().join("store.sqlite"))
                .expect("persistent analyzer store"),
        );
        let provider: Arc<dyn ResolutionBackfillProvider> = Arc::new(EmptyResolutionProvider {
            store: Arc::clone(&store),
        });
        let token = CancellationToken::new();
        let released = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let writer_store = Arc::clone(&store);
        let writer_released = Arc::clone(&released);
        let writer = std::thread::spawn(move || {
            let path = writer_store
                .db_path()
                .expect("persistent analyzer store path");
            // Every build-phase writer holds this lock for its write and
            // leaves the store's write epoch odd while the job runs.
            let lock = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::acquire(
                path,
                "test concurrent resolution publisher",
            )
            .expect("test writer build lock");
            let writer_store = Arc::clone(&writer_store);
            crate::analyzer::store::concrete_store_for_test(writer_store.as_ref())
                .conn
                .execute_fixture(move |conn| {
                    conn.execute(
                        "UPDATE resolution_producer_epochs
                         SET producer_epoch = producer_epoch",
                        [],
                    )
                    .expect("test writer store update");
                    started_tx.send(()).expect("record test writer start");
                    // A real resolution publication can outlast several quick
                    // verification scans, which is the failure this test pins.
                    std::thread::sleep(Duration::from_secs(1));
                    writer_released.store(true, Ordering::SeqCst);
                });
            drop(lock);
        });
        started_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("test writer started");
        let checks_before = resolution_completeness_check_count_for_test(&store);
        let outcome =
            ensure_standalone_resolution(Language::Java, Arc::clone(&provider), &token, &token)
                .expect("standalone resolution readiness");
        assert!(
            matches!(outcome, ResolutionEnsureOutcome::Ready(_)),
            "{outcome:?}"
        );
        assert!(
            resolution_completeness_check_count_for_test(&store) >= checks_before + 2,
            "the stable answer must be proven by a scan after the unstable first attempt"
        );
        assert!(
            released.load(Ordering::SeqCst),
            "verification returned Ready while the test publisher still held the store write"
        );
        writer.join().expect("test writer thread");
    }

    #[test]
    fn resolution_backfill_summary_only_timeout_reports_still_preparing() {
        use std::sync::{Condvar, mpsc};
        struct SummaryOnly {
            store: Arc<AnalyzerStore>,
            identity: Arc<dyn std::any::Any + Send + Sync>,
            started: Mutex<Option<mpsc::Sender<()>>>,
            gate: (Mutex<bool>, Condvar),
            ready: std::sync::atomic::AtomicBool,
        }
        impl ResolutionBackfillProvider for SummaryOnly {
            fn indexed_files(&self) -> Vec<ProjectFile> {
                Vec::new()
            }
            fn selected_blob_key(&self, _: &ProjectFile) -> SelectedBlobKey {
                unreachable!()
            }
            fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots> {
                Arc::default()
            }
            fn store(&self) -> &Arc<AnalyzerStore> {
                &self.store
            }
            fn can_write(&self) -> bool {
                true
            }
            fn resolution_epoch(&self) -> &'static str {
                "summary-only-test"
            }
            fn warm_view_identity(
                &self,
            ) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)> {
                Some((
                    Arc::downgrade(&self.identity),
                    StableDigest::from_array([0; 32]),
                ))
            }
            fn resolution_context_ready(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &str,
                _: &CancellationToken,
            ) -> Result<bool, StoreError> {
                Ok(self.ready.load(Ordering::Acquire))
            }
            fn ensure_resolution_context(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &CancellationToken,
            ) -> Result<ResolutionContextEnsureOutcome, StoreError> {
                self.started
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .send(())
                    .unwrap();
                let mut released = self.gate.0.lock().unwrap();
                while !*released {
                    released = self.gate.1.wait(released).unwrap();
                }
                self.ready.store(true, Ordering::Release);
                Ok(ResolutionContextEnsureOutcome::Ready)
            }
            fn possible_projections(&self, _: &ProjectFile) -> &'static [&'static str] {
                &[]
            }
            fn prepare_resolution(
                &self,
                _: &ProjectFile,
                _: &BlobKey,
                _: usize,
                _: &CancellationToken,
            ) -> Result<Option<PreparedResolutionRows>, StoreError> {
                unreachable!()
            }
        }
        let store: Arc<AnalyzerStore> =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let (started, received) = mpsc::channel();
        let provider = Arc::new(SummaryOnly {
            store,
            identity: Arc::new(()),
            started: Mutex::new(Some(started)),
            gate: (Mutex::new(false), Condvar::new()),
            ready: std::sync::atomic::AtomicBool::new(true),
        });
        let build = CancellationToken::new();
        let expired = CancellationToken::new().with_timeout(std::time::Duration::ZERO);
        assert!(expired.is_cancelled());
        assert!(expired.is_timed_out());
        let cold =
            ensure_standalone_resolution(Language::Go, provider.clone(), &build, &expired).unwrap();
        assert!(
            matches!(
                cold,
                ResolutionEnsureOutcome::Ready(_) | ResolutionEnsureOutcome::StillPreparing { .. }
            ),
            "{cold:?}"
        );
        assert!(
            received.try_recv().is_err(),
            "ready cold view ran ensure_resolution_context"
        );
        let live = CancellationToken::new();
        assert!(matches!(
            ensure_standalone_resolution(Language::Go, provider.clone(), &build, &live).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        assert!(
            WARM_READY_CACHE
                .lock()
                .unwrap()
                .iter()
                .any(|entry| Weak::ptr_eq(&entry.store_lifetime, &provider.store.lifetime()))
        );
        let warm =
            ensure_standalone_resolution(Language::Go, provider.clone(), &build, &expired).unwrap();
        assert!(
            matches!(warm, ResolutionEnsureOutcome::Ready(_)),
            "{warm:?}"
        );
        assert!(
            received.try_recv().is_err(),
            "ready warm view spawned a flight"
        );
        WARM_READY_CACHE
            .lock()
            .unwrap()
            .retain(|entry| !Weak::ptr_eq(&entry.store_lifetime, &provider.store.lifetime()));
        provider.ready.store(false, Ordering::Release);
        let wait = CancellationToken::new().with_timeout(std::time::Duration::from_millis(200));
        let result =
            ensure_standalone_resolution(Language::Go, provider.clone(), &build, &wait).unwrap();
        received
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        *provider.gate.0.lock().unwrap() = true;
        provider.gate.1.notify_all();
        assert!(wait.is_timed_out());
        assert_eq!(
            result,
            ResolutionEnsureOutcome::StillPreparing {
                completed: 0,
                total: 1
            }
        );
        assert!(matches!(
            ensure_standalone_resolution(Language::Go, provider, &build, &CancellationToken::new())
                .unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
    }

    #[test]
    fn request_cancellation_interrupts_context_check_and_keeps_build_flight() {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;
        struct SlowContext {
            inner: EmptyResolutionProvider,
            started: Mutex<Option<mpsc::Sender<()>>>,
            checks: AtomicUsize,
            ready: AtomicBool,
        }
        impl ResolutionBackfillProvider for SlowContext {
            fn indexed_files(&self) -> Vec<ProjectFile> {
                Vec::new()
            }
            fn selected_blob_key(&self, _: &ProjectFile) -> SelectedBlobKey {
                unreachable!()
            }
            fn selected_snapshots(&self) -> Arc<crate::analyzer::store::WorkspaceSnapshots> {
                Arc::default()
            }
            fn store(&self) -> &Arc<AnalyzerStore> {
                &self.inner.store
            }
            fn can_write(&self) -> bool {
                true
            }
            fn resolution_epoch(&self) -> &'static str {
                "slow-context-test"
            }
            fn warm_view_identity(
                &self,
            ) -> Option<(Weak<dyn std::any::Any + Send + Sync>, StableDigest)> {
                None
            }
            fn resolution_context_ready(
                &self,
                _: &Arc<AnalyzerStore>,
                _: &str,
                cancellation: &CancellationToken,
            ) -> Result<bool, StoreError> {
                if self.checks.fetch_add(1, Ordering::SeqCst) == 0 {
                    self.started
                        .lock()
                        .unwrap()
                        .take()
                        .unwrap()
                        .send(())
                        .unwrap();
                    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
                    while !cancellation.is_cancelled() && std::time::Instant::now() < until {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    assert!(
                        cancellation.is_cancelled(),
                        "request cancellation did not reach context check"
                    );
                    return Ok(false);
                }
                Ok(self.ready.load(Ordering::SeqCst))
            }
            fn ensure_resolution_context(
                &self,
                _: &Arc<AnalyzerStore>,
                cancel: &CancellationToken,
            ) -> Result<ResolutionContextEnsureOutcome, StoreError> {
                assert!(!cancel.is_cancelled(), "durable build was cancelled");
                self.ready.store(true, Ordering::SeqCst);
                Ok(ResolutionContextEnsureOutcome::Ready)
            }
            fn possible_projections(&self, _: &ProjectFile) -> &'static [&'static str] {
                &[]
            }
            fn prepare_resolution(
                &self,
                _: &ProjectFile,
                _: &BlobKey,
                _: usize,
                _: &CancellationToken,
            ) -> Result<Option<PreparedResolutionRows>, StoreError> {
                unreachable!()
            }
        }
        let store: Arc<AnalyzerStore> =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());
        let (sent, started) = mpsc::channel();
        let provider = Arc::new(SlowContext {
            inner: EmptyResolutionProvider { store },
            started: Mutex::new(Some(sent)),
            checks: AtomicUsize::new(0),
            ready: AtomicBool::new(false),
        });
        let build = CancellationToken::new();
        let wait = CancellationToken::new();
        let worker_provider = provider.clone();
        let worker_build = build.clone();
        let worker_wait = wait.clone();
        let (done, received) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            done.send(ensure_standalone_resolution(
                Language::Go,
                worker_provider,
                &worker_build,
                &worker_wait,
            ))
            .unwrap();
        });
        started
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        wait.cancel();
        let outcome = received
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("request did not return promptly")
            .unwrap();
        assert!(
            matches!(outcome, ResolutionEnsureOutcome::StillPreparing { .. }),
            "{outcome:?}"
        );
        thread.join().unwrap();
        assert!(matches!(
            ensure_standalone_resolution(Language::Go, provider, &build, &CancellationToken::new())
                .unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
    }

    #[test]
    fn resolution_backfill_wait_timeout_preserves_live_flight() {
        let flight: Arc<Flight> = crate::analyzer::backfill_flight::new_flight(2);
        flight.0.lock().unwrap().completed = 1;
        let build = CancellationToken::new();
        assert!(flight_join(&flight, &build));
        let wait = CancellationToken::new();
        wait.cancel();
        assert_eq!(
            flight_wait(&flight, &build, &wait).unwrap(),
            ResolutionEnsureOutcome::StillPreparing {
                completed: 1,
                total: 2
            }
        );
        assert!(!flight.0.lock().unwrap().flight_cancellation.is_cancelled());
        flight_finish(
            &flight,
            Ok(ResolutionEnsureOutcome::Ready(
                ResolutionEnsureReport::default(),
            )),
        );
        assert!(matches!(
            flight_wait(&flight, &build, &wait).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
    }

    #[test]
    fn resolution_backfill_flight_cancels_only_after_every_build_caller() {
        let flight: Arc<Flight> = crate::analyzer::backfill_flight::new_flight(1);
        let first = CancellationToken::new();
        let second = CancellationToken::new();
        assert!(flight_join(&flight, &first));
        assert!(flight_join(&flight, &second));
        first.cancel();
        assert!(!flight.0.lock().unwrap().flight_cancellation.is_cancelled());
        second.cancel();
        assert!(flight.0.lock().unwrap().flight_cancellation.is_cancelled());
        assert!(!flight_join(&flight, &CancellationToken::new()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "a2a064dcb97c: active publication guard must cover separate handles to the same database"
    )]
    fn publication_guard_is_shared_across_handles_to_same_database() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared.db");
        let shared_alias = dir.path().join(".").join("shared.db");
        let other = dir.path().join("other.db");
        let first: Arc<AnalyzerStore> = Arc::new(
            crate::analyzer::store::ConcreteAnalyzerStore::open_persistent(&shared).unwrap(),
        );
        let second: Arc<AnalyzerStore> = Arc::new(
            crate::analyzer::store::ConcreteAnalyzerStore::open_persistent(&shared_alias).unwrap(),
        );
        let independent: Arc<AnalyzerStore> = Arc::new(
            crate::analyzer::store::ConcreteAnalyzerStore::open_persistent(&other).unwrap(),
        );
        let ephemeral: Arc<AnalyzerStore> =
            Arc::new(crate::analyzer::store::ConcreteAnalyzerStore::open_ephemeral().unwrap());

        assert!(!has_active_publications(&first));
        assert!(!has_active_publications(&second));
        assert!(!has_active_publications(&independent));
        assert!(!has_active_publications(&ephemeral));

        let guard = PublicationGuard::new(&first);
        assert!(has_active_publications(&first));
        assert!(
            has_active_publications(&second),
            "separate persistent handles to the same DB must observe the active publication"
        );
        assert!(
            !has_active_publications(&independent),
            "independent persistent databases must not block each other"
        );
        assert!(
            !has_active_publications(&ephemeral),
            "ephemeral stores must not be blocked by persistent publications"
        );
        drop(guard);

        assert!(!has_active_publications(&first));
        assert!(!has_active_publications(&second));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_gate {
    use super::*;
    type Gate = Arc<dyn Fn() + Send + Sync>;
    static GATES: std::sync::Mutex<Vec<(usize, Gate)>> = std::sync::Mutex::new(Vec::new());
    static WITNESS_GATES: std::sync::Mutex<Vec<(usize, Gate)>> = std::sync::Mutex::new(Vec::new());
    type WaitGate = Arc<dyn Fn(&CancellationToken) + Send + Sync>;
    static WAIT_GATES: Mutex<Vec<(usize, WaitGate)>> = Mutex::new(Vec::new());
    pub struct WaitPause(usize);
    impl Drop for WaitPause {
        fn drop(&mut self) {
            WAIT_GATES
                .lock()
                .unwrap()
                .retain(|(store, _)| *store != self.0);
        }
    }
    pub fn before_wait(
        store: &Arc<AnalyzerStore>,
        gate: impl Fn(&CancellationToken) + Send + Sync + 'static,
    ) -> WaitPause {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut gates = WAIT_GATES.lock().unwrap();
        gates.retain(|(candidate, _)| *candidate != id);
        gates.push((id, Arc::new(gate)));
        WaitPause(id)
    }
    pub(super) fn run_before_wait(store: &Arc<AnalyzerStore>, wait: &CancellationToken) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let gate = WAIT_GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, gate)| Arc::clone(gate));
        if let Some(gate) = gate {
            gate(wait);
        }
    }
    pub struct WitnessPause(usize);
    impl Drop for WitnessPause {
        fn drop(&mut self) {
            WITNESS_GATES
                .lock()
                .unwrap()
                .retain(|(store, _)| *store != self.0);
        }
    }
    pub fn pause_before_witness(
        store: &Arc<AnalyzerStore>,
        gate: impl Fn() + Send + Sync + 'static,
    ) -> WitnessPause {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut gates = WITNESS_GATES.lock().unwrap();
        gates.retain(|(candidate, _)| *candidate != id);
        gates.push((id, Arc::new(gate)));
        WitnessPause(id)
    }
    pub(super) fn run_before_witness(store: &Arc<AnalyzerStore>) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let gate = WITNESS_GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, gate)| gate.clone());
        if let Some(gate) = gate {
            gate();
        }
    }
    pub struct Pause(usize);
    impl Drop for Pause {
        fn drop(&mut self) {
            GATES.lock().unwrap().retain(|(store, _)| *store != self.0);
        }
    }
    pub fn pause(store: &Arc<AnalyzerStore>, gate: impl Fn() + Send + Sync + 'static) -> Pause {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut gates = GATES.lock().unwrap();
        gates.retain(|(candidate, _)| *candidate != id);
        gates.push((id, Arc::new(gate)));
        Pause(id)
    }
    pub(super) fn run(store: &Arc<AnalyzerStore>) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let gate = GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, gate)| gate.clone());
        if let Some(gate) = gate {
            gate();
        }
    }
    type WorkerHook = Arc<dyn Fn() -> Result<(), StoreError> + Send + Sync>;
    type PublishHook = Arc<dyn Fn(usize) + Send + Sync>;
    static WORKER_HOOKS: Mutex<Vec<(usize, WorkerHook)>> = Mutex::new(Vec::new());
    static PUBLISH_HOOKS: Mutex<Vec<(usize, PublishHook)>> = Mutex::new(Vec::new());
    static TRACKERS: Mutex<Vec<(usize, Arc<AtomicUsize>)>> = Mutex::new(Vec::new());
    pub struct PipelineHooks(usize, Arc<AtomicUsize>);
    impl PipelineHooks {
        pub fn reserved_bytes(&self) -> usize {
            self.1.load(Ordering::SeqCst)
        }
    }
    impl Drop for PipelineHooks {
        fn drop(&mut self) {
            TRACKERS.lock().unwrap().retain(|(id, _)| *id != self.0);
            WORKER_HOOKS.lock().unwrap().retain(|(id, _)| *id != self.0);
            PUBLISH_HOOKS
                .lock()
                .unwrap()
                .retain(|(id, _)| *id != self.0);
        }
    }
    pub fn pipeline_hooks(
        store: &Arc<AnalyzerStore>,
        worker: impl Fn() -> Result<(), StoreError> + Send + Sync + 'static,
        publish: impl Fn(usize) + Send + Sync + 'static,
    ) -> PipelineHooks {
        let id = Arc::as_ptr(store) as *const () as usize;
        WORKER_HOOKS.lock().unwrap().push((id, Arc::new(worker)));
        PUBLISH_HOOKS.lock().unwrap().push((id, Arc::new(publish)));
        let counter = Arc::new(AtomicUsize::new(0));
        TRACKERS.lock().unwrap().push((id, counter.clone()));
        PipelineHooks(id, counter)
    }
    pub(super) fn run_worker(store: &Arc<AnalyzerStore>) -> Result<(), StoreError> {
        let id = Arc::as_ptr(store) as *const () as usize;
        let hook = WORKER_HOOKS
            .lock()
            .unwrap()
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, f)| f.clone());
        if let Some(hook) = hook {
            hook()?;
        }
        Ok(())
    }
    pub(super) fn run_publish(store: &Arc<AnalyzerStore>, count: usize) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let hook = PUBLISH_HOOKS
            .lock()
            .unwrap()
            .iter()
            .find(|(key, _)| *key == id)
            .map(|(_, f)| f.clone());
        if let Some(hook) = hook {
            hook(count);
        }
    }
    pub(super) fn tracker(
        store: &Arc<AnalyzerStore>,
    ) -> super::super::backfill_flight::ReservationTracker {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut trackers = TRACKERS.lock().unwrap();
        let bytes = trackers
            .iter()
            .position(|(key, _)| *key == id)
            .map(|index| trackers.remove(index).1);
        super::super::backfill_flight::ReservationTracker { bytes }
    }
    pub fn flight_state(store: &Arc<AnalyzerStore>, language: Language) -> (usize, usize) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut count = 0;
        let mut callers = 0;
        for ((_, candidate, candidate_language, _, _), flight) in FLIGHTS.lock().unwrap().iter() {
            if *candidate != id || *candidate_language != language {
                continue;
            }
            if let Some(flight) = flight.upgrade() {
                let state = flight.0.lock().unwrap();
                if state.finished.is_none() && !state.flight_cancellation.is_cancelled() {
                    count += 1;
                    callers = callers.max(state.caller_build_tokens.len());
                }
            }
        }
        (count, callers)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_refresh_gate {
    use super::*;
    type Gate = Arc<dyn Fn() + Send + Sync>;
    static GATES: std::sync::Mutex<Vec<(usize, Gate)>> = std::sync::Mutex::new(Vec::new());
    pub fn flight_active(store: &Arc<AnalyzerStore>, language: Language) -> bool {
        active_store_language(store, language)
    }
    pub struct Pause(usize);
    impl Drop for Pause {
        fn drop(&mut self) {
            GATES.lock().unwrap().retain(|(store, _)| *store != self.0);
        }
    }
    pub fn pause(store: &Arc<AnalyzerStore>, gate: impl Fn() + Send + Sync + 'static) -> Pause {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut gates = GATES.lock().unwrap();
        gates.retain(|(candidate, _)| *candidate != id);
        gates.push((id, Arc::new(gate)));
        Pause(id)
    }
    pub(super) fn run(store: &Arc<AnalyzerStore>) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let gate = GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, gate)| gate.clone());
        if let Some(gate) = gate {
            gate();
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_verify_gate {
    use super::*;
    type Gate = Arc<dyn Fn() + Send + Sync>;
    static GATES: std::sync::Mutex<Vec<(usize, Gate)>> = std::sync::Mutex::new(Vec::new());
    pub(super) fn is_armed(store: &Arc<AnalyzerStore>) -> bool {
        let id = Arc::as_ptr(store) as *const () as usize;
        GATES
            .lock()
            .unwrap()
            .iter()
            .any(|(candidate, _)| *candidate == id)
    }
    pub struct Pause(usize);
    impl Drop for Pause {
        fn drop(&mut self) {
            GATES.lock().unwrap().retain(|(store, _)| *store != self.0);
        }
    }
    pub fn pause(store: &Arc<AnalyzerStore>, gate: impl Fn() + Send + Sync + 'static) -> Pause {
        let id = Arc::as_ptr(store) as *const () as usize;
        let mut gates = GATES.lock().unwrap();
        gates.retain(|(candidate, _)| *candidate != id);
        gates.push((id, Arc::new(gate)));
        Pause(id)
    }
    pub(super) fn run(store: &Arc<AnalyzerStore>) {
        let id = Arc::as_ptr(store) as *const () as usize;
        let gate = GATES
            .lock()
            .unwrap()
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, gate)| gate.clone());
        if let Some(gate) = gate {
            gate();
        }
    }
}

#[cfg(test)]
thread_local! {
    static WARM_READY_OWNER: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn observe_warm_ready_view(view: &ResolutionView<'_>) {
    if let ResolutionView::Workspace(workspace) = view {
        WARM_READY_OWNER.set(Some(workspace.analyzer().request_memo_owner_id()));
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21825: warm readiness cloned away the request memo registry"
)]
fn warm_ready_borrows_the_request_memo_owner() {
    use crate::analyzer::multi_analyzer::WorkspaceBuildContext;
    use crate::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

    let temp = tempfile::tempdir().unwrap();
    let project: Arc<dyn crate::Project> =
        Arc::new(crate::TestProject::new(temp.path(), Language::Go));
    let store =
        crate::analyzer::tree_sitter_analyzer::ephemeral_store_context(project.as_ref()).unwrap();
    let context = WorkspaceBuildContext::new(project, Default::default(), store, None);
    let workspace = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new_for_workspace(
        Default::default(),
        Arc::new(context),
    )));
    let _scope = AnalyzerQueryScope::new(workspace.analyzer());
    let owner = workspace.analyzer().request_memo_owner_id();
    let token = CancellationToken::new();
    for probe in [
        verify_resolution_for_languages,
        ensure_resolution_for_languages,
    ] {
        WARM_READY_OWNER.set(None);
        assert!(matches!(
            probe(&workspace, &[], &token, &token).unwrap(),
            ResolutionEnsureOutcome::Ready(_)
        ));
        assert_eq!(WARM_READY_OWNER.take(), Some(owner));
    }
}
