//! Binding mutation is available only through transitions that retire producers.

use super::{
    IndexWarmer, PackInstallFailure, PackRefresh, PackSettler, SemanticPackWarm, SessionWatcher,
    WorkspaceAnalyzer, WorkspaceLifetime, WorkspaceRoot,
};
use crate::analyzer::semantic_model::runtime::SemanticModelWorkerSlot;
use crate::analyzer::workspace::VerifiedPythonRuntimeRecovery;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Weak};

pub(super) struct WorkspaceSession {
    /// The lineage this session installs epochs on: one per resident workspace,
    /// carried by every published snapshot so a superseded generation's fills
    /// can be retired.
    pub(super) generation_lineage: brokk_bifrost_core::budgeted_value_cache::GenerationLineage,
    // Store replacements can outlive their installation in concurrent requests.
    // Weak references allow each live cache to be fenced without retaining it.
    pub(super) generation_stores: Vec<Weak<crate::analyzer::store::AnalyzerStore>>,
    #[cfg(test)]
    pub(super) snapshot_publications: u64,
    /// Monotonic counter bumped on every source fence (`install_pinned_snapshot`),
    /// never on same-source pack settlement (`install_pack_snapshot`).
    pub(super) source_fence_generation: u64,
    /// Mutated only through [`BoundSnapshot`] / [`WorkspaceSession::publish`] /
    /// [`WorkspaceSession::publish_settled`], which retire outgoing owners and
    /// keep `revision` true to the published snapshot.
    pub(super) snapshot: BoundSnapshot,
    /// The commit `snapshot` was built from, when its build could be bound to
    /// one (#15006). Every publication that is not a clean build or a
    /// successful `update_to_revision` clears it.
    pub(super) revision: Option<crate::revision_record::RecordedRevision>,
    /// Whether builds of this session capture a revision: only sessions that
    /// can serve `update_to_revision` (Manual update mode) pay the capture.
    pub(super) records_revisions: bool,
    pub(super) document_root: Arc<WorkspaceRoot>,
    /// Read through [`WorkspaceSession::pack_activation`]; the warm is settled
    /// for a synchronously assembled session and may still be running for a
    /// deferred one.
    pub(super) semantic_packs: Arc<SemanticPackWarm>,
    /// Warms a pack refresh replaced while their workers were still running.
    /// Their results can no longer match `semantic_packs`, so they are never
    /// published, but each worker owns an analyzer clone and is joined when the
    /// session drops.
    pub(super) retired_pack_warms: Vec<Arc<SemanticPackWarm>>,
    pub(super) refresh: PackRefresh,
    /// Ecosystems explicitly requested by a deferred ecosystem refresh (such as
    /// JVM toolchain verification) that are not tracked in
    /// `stale_dependency_ecosystems()`.
    pub(super) deferred_refresh_ecosystems: Vec<crate::analyzer::DependencyPackEcosystem>,
    /// While a retired activation is being replaced, queries can still use
    /// the installed source selection with packs reported as pending.
    pub(super) recovering_pack_install: bool,
    /// A generation cutover observed while installing packs must not turn a
    /// later query's stale-source error into an implicit manual refresh.
    pub(super) pack_candidate_lost_generation: bool,
    pub(super) pack_settler: Option<PackSettler>,
    pub(super) pack_install_failure: Option<PackInstallFailure>,
    pub(super) watcher: SessionWatcher,
    /// Drained source events remain an obligation until their replacement is
    /// installed; a transient lease write must not consume the only event.
    pub(super) pending_changes: crate::project_watcher::ChangeDelta,
    pub(super) pending_recovery: Option<super::PendingRecovery>,
    pub(super) usage_index_warm: Option<std::thread::JoinHandle<()>>,
    pub(super) index_warmer: Arc<IndexWarmer>,
    /// The revisions the snapshot selected before the latest fence (an update
    /// that publishes the next revision), held against cache collection so a
    /// request still reading the replaced snapshot keeps them (#13570). The
    /// next fence replaces them and the session's end releases them.
    pub(super) fence_pins: Vec<crate::analyzer::store::RevisionPin>,
    /// The revisions the current snapshot selects, held for as long as it is
    /// current, so collection can never retire a revision a live session
    /// uses. A fence pins the new current, then moves these into `fence_pins`.
    pub(super) current_pins: Vec<crate::analyzer::store::RevisionPin>,
    /// Hosted resident server only (#15007): set when JDK verification finds
    /// its observation stale after readiness. The next foreground writer
    /// drains it and refreshes the JVM activation before it returns, instead
    /// of a background dispatcher publishing while a read runs.
    pub(super) hosted_jvm_refresh: Option<Arc<AtomicBool>>,
    /// Copied from the owning service: whether the resolved toolset
    /// advertises a semantic tool, so hosted activation pre-installs persisted
    /// semantic IR only for a toolset that reads it.
    pub(super) advertises_semantic_tools: bool,
    pub(super) advertises_resolution_tools: super::HostedResolutionPreinstall,
    // Last field: the slot outlives every session-owned worker and snapshot.
    pub(super) lifetime: Option<Arc<WorkspaceLifetime>>,
}

impl WorkspaceSession {
    pub(super) fn new(
        snapshot: Arc<WorkspaceAnalyzer>,
        records_revisions: bool,
        document_root: Arc<WorkspaceRoot>,
        semantic_packs: Arc<SemanticPackWarm>,
        watcher: SessionWatcher,
        usage_index_warm: Option<std::thread::JoinHandle<()>>,
    ) -> Self {
        Self {
            generation_lineage: snapshot
                .generation_snapshot()
                .expect("session construction requires a generation token")
                .lineage(),
            generation_stores: Vec::new(),
            #[cfg(test)]
            snapshot_publications: 0,
            source_fence_generation: 0,
            snapshot: BoundSnapshot::initial(snapshot),
            revision: None,
            records_revisions,
            document_root,
            semantic_packs,
            retired_pack_warms: Vec::new(),
            refresh: PackRefresh::Idle,
            deferred_refresh_ecosystems: Vec::new(),
            recovering_pack_install: false,
            pack_candidate_lost_generation: false,
            pack_settler: None,
            pack_install_failure: None,
            watcher,
            pending_changes: Default::default(),
            pending_recovery: None,
            usage_index_warm,
            index_warmer: IndexWarmer::new(),
            fence_pins: Vec::new(),
            current_pins: Vec::new(),
            hosted_jvm_refresh: None,
            advertises_semantic_tools: true,
            advertises_resolution_tools: super::HostedResolutionPreinstall::All,
            lifetime: None,
        }
    }

    /// Install the next lineage epoch on the candidate's store cache and fence
    /// the superseded fills of every other live store. Every publication that
    /// advances `source_fence_generation` runs this before installing the
    /// snapshot; a same-generation pack settlement does not.
    pub(super) fn advance_generation(&mut self, next: &mut Arc<WorkspaceAnalyzer>) {
        let store = next.store().expect("resident snapshot has a store");
        let token = store
            .preparation_cache()
            .composition_cache()
            .composed_search_inputs
            .install_generation(&self.generation_lineage);
        let current_store = Arc::downgrade(store);
        self.generation_stores.retain(|weak| {
            if let Some(store) = weak.upgrade() {
                if !weak.ptr_eq(&current_store) {
                    store
                        .preparation_cache()
                        .composition_cache()
                        .composed_search_inputs
                        .retire_generation(&token);
                }
                true
            } else {
                false
            }
        });
        if !self
            .generation_stores
            .iter()
            .any(|previous| previous.ptr_eq(&current_store))
        {
            self.generation_stores.push(current_store);
        }
        Arc::make_mut(next).set_generation_snapshot(token);
    }
}

pub(super) fn same_publication_owner(old: &WorkspaceAnalyzer, new: &WorkspaceAnalyzer) -> bool {
    std::ptr::eq(old, new)
        || old
            .analyzer()
            .snapshot_caches()
            .zip(new.analyzer().snapshot_caches())
            .is_some_and(|(old, new)| std::ptr::eq(old, new))
}

fn transition<R>(
    outgoing: Option<&WorkspaceAnalyzer>,
    replay_to: Option<(&WorkspaceAnalyzer, Option<VerifiedPythonRuntimeRecovery>)>,
    install: impl FnOnce() -> R,
) -> R {
    if let Some(outgoing) = outgoing {
        match replay_to {
            Some((fresh, verified)) => {
                outgoing.retire_and_handoff_semantic_model_runtime_recovery_to(fresh, verified)
            }
            None => outgoing.retire_semantic_model_activation(),
        }
    }
    install()
}

#[derive(Default)]
pub(super) struct SessionBinding(Option<WorkspaceSession>);

impl SessionBinding {
    pub(super) fn from_initial(session: Option<WorkspaceSession>) -> Self {
        Self(session)
    }

    #[cfg(test)]
    pub(super) fn initial(session: WorkspaceSession) -> Self {
        Self(Some(session))
    }

    pub(super) fn as_mut(&mut self) -> Option<&mut WorkspaceSession> {
        self.0.as_mut()
    }

    pub(super) fn take(&mut self) -> Option<WorkspaceSession> {
        let outgoing = self.0.as_ref().map(|session| Arc::clone(&session.snapshot));
        let predecessors = self
            .0
            .as_mut()
            .map(|session| session.snapshot.take_pack_predecessors())
            .unwrap_or_default();
        transition(outgoing.as_deref(), None, || {
            for (predecessor, worker_slot) in predecessors {
                if let Some(predecessor) = predecessor.upgrade() {
                    predecessor.retire_semantic_model_activation();
                } else {
                    worker_slot.close_admission();
                }
            }
            self.0.take()
        })
    }

    pub(super) fn replace(&mut self, next: WorkspaceSession) -> Option<WorkspaceSession> {
        let outgoing = self.0.as_ref().map(|session| Arc::clone(&session.snapshot));
        let predecessors = self
            .0
            .as_mut()
            .map(|session| session.snapshot.take_pack_predecessors())
            .unwrap_or_default();
        transition(outgoing.as_deref(), None, || {
            for (predecessor, worker_slot) in predecessors {
                if let Some(predecessor) = predecessor.upgrade() {
                    predecessor.retire_semantic_model_activation();
                } else {
                    worker_slot.close_admission();
                }
            }
            self.0.replace(next)
        })
    }
}

impl std::ops::Deref for SessionBinding {
    type Target = Option<WorkspaceSession>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(super) struct BoundSnapshot {
    current: Arc<WorkspaceAnalyzer>,
    /// Pre-activation / interim snapshots superseded by same-source pack
    /// settlement (`replace_pack_activated`), paired with their worker slot so
    /// a source fence or session teardown closes `warm.worker` even if the
    /// superseded `Arc<WorkspaceAnalyzer>` already dropped (#13570, #14377).
    pack_predecessors: Vec<(Weak<WorkspaceAnalyzer>, SemanticModelWorkerSlot)>,
}

impl BoundSnapshot {
    fn initial(snapshot: Arc<WorkspaceAnalyzer>) -> Self {
        Self {
            current: snapshot,
            pack_predecessors: Vec::new(),
        }
    }

    pub(super) fn take_pack_predecessors(
        &mut self,
    ) -> Vec<(Weak<WorkspaceAnalyzer>, SemanticModelWorkerSlot)> {
        std::mem::take(&mut self.pack_predecessors)
    }

    pub(super) fn replace(&mut self, next: Arc<WorkspaceAnalyzer>) {
        // Installing an activated Arc clone preserves the SAME publication owner.
        let same_owner = same_publication_owner(&self.current, &next);
        let outgoing = Arc::clone(&self.current);
        let predecessors = self.take_pack_predecessors();
        transition((!same_owner).then_some(outgoing.as_ref()), None, || {
            for (predecessor, worker_slot) in predecessors {
                if let Some(predecessor) = predecessor.upgrade() {
                    if !same_publication_owner(&predecessor, &next) {
                        predecessor.retire_semantic_model_activation();
                    }
                } else {
                    worker_slot.close_admission();
                }
            }
            self.current = next;
        });
    }

    pub(super) fn replace_replaying(
        &mut self,
        next: Arc<WorkspaceAnalyzer>,
        verified: Option<VerifiedPythonRuntimeRecovery>,
    ) {
        let same_owner = same_publication_owner(&self.current, &next);
        let outgoing = Arc::clone(&self.current);
        let predecessors = self.take_pack_predecessors();
        let fresh = Arc::clone(&next);
        transition(
            (!same_owner).then_some(outgoing.as_ref()),
            (!same_owner).then_some((fresh.as_ref(), verified)),
            || {
                for (predecessor, worker_slot) in predecessors {
                    if let Some(predecessor) = predecessor.upgrade() {
                        if !same_publication_owner(&predecessor, &next) {
                            predecessor.retire_semantic_model_activation();
                        }
                    } else {
                        worker_slot.close_admission();
                    }
                }
                self.current = next;
            },
        );
    }

    /// Promote a pack-activated clone of the same source snapshot without
    /// retiring the outgoing predecessor while in-flight same-source queries
    /// (e.g. `run_policy`) still hold it. The next source fence or session
    /// teardown retires `current` and all predecessors together.
    pub(super) fn replace_pack_activated(&mut self, next: Arc<WorkspaceAnalyzer>) {
        if !same_publication_owner(&self.current, &next) {
            self.pack_predecessors.push((
                Arc::downgrade(&self.current),
                self.current.semantic_model_worker_slot(),
            ));
        }
        self.current = next;
    }
}

impl std::ops::Deref for BoundSnapshot {
    type Target = Arc<WorkspaceAnalyzer>;
    fn deref(&self) -> &Self::Target {
        &self.current
    }
}
