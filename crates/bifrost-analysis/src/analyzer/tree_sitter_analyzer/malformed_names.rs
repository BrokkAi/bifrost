//! The analyzer side of the name-tool coverage of malformed JVM files (#21856):
//! which live file of this analyzer's language could hold a declaration a name
//! query selects but the rows lost to error recovery.
//!
//! A persisted blob answers through its stored words, bound to live paths with
//! the same oid, variant and language checks the declaration lookup applies. A
//! dirty or overlay file may have no selected stored words: its captured or live facts
//! decide, and a file whose parse recovered anything, or is not proven
//! complete, makes every name of its language possible (the live-edit limit the
//! owner accepted).
//!
//! The live paths the selected revision does not describe are exactly the
//! union of dirty and overlay paths.
//!
//! The dirty entries are captured before the persisted read and merged as
//! captured, never retried: a concurrent retry may publish a blob and then
//! remove its entry, and a capture taken after the read could miss the file in
//! both. Coverage never publishes a file, and it never inspects a file the
//! question cannot be about.

use super::TreeSitterAnalyzerCore;
use crate::analyzer::name_coverage::{
    MalformedNameOutcome, MalformedNameQuery, admitted_blobs, terminal_words,
};
use crate::analyzer::structural::provider::{
    StructuralFactProvider, StructuralFactsLimitedOutcome,
};
use crate::analyzer::{IAnalyzer, ProjectFile};
use brokk_bifrost_core::analyzer::model::ParseCompleteness;
use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
use brokk_bifrost_core::cancellation::{CancellationToken, is_cancelled_at_checkpoint};
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_store_api::file_state::FileState;
use std::collections::HashSet;

impl TreeSitterAnalyzerCore {
    /// The least-path live file of this analyzer's language that could hold a
    /// declaration `query` selects, restricted to `anchor` when one is given.
    pub(crate) fn malformed_name_witness_of(
        &self,
        query: &MalformedNameQuery<'_>,
        anchor: Option<&ProjectFile>,
        cancellation: &CancellationToken,
    ) -> MalformedNameOutcome {
        let Some(spec) = self.adapter.structural_spec() else {
            return MalformedNameOutcome::NoWitness;
        };
        if cancellation.is_cancelled() {
            return MalformedNameOutcome::Cancelled;
        }
        // The answer is never reused (owner decision, #21856). Its live inputs
        // (dirty and overlay files) can change within one
        // generation, and the scope read below names only the indexed
        // selection, so no recorded key could prove a retained answer still
        // holds after such a change, even one taken while every file was clean.
        IAnalyzer::record_attributed_dependences(
            self,
            crate::analyzer::ReadLedger::mark_refused_dependences,
            1,
        );
        IAnalyzer::join_reuse_verdict(
            self,
            ReuseVerdict::ExecutionDependent(ExecutionCause::ReuseRefused),
        );
        // Captured before the persisted read (see the module documentation).
        let dirty = self.state.dirty_state_view();
        #[cfg(any(test, feature = "test-support"))]
        run_witness_hook(
            self.project.root(),
            MalformedWitnessStage::AfterDirtyCapture,
        );
        let langs = self.storage_language_keys_for_queries();
        let store = &self.store_context.store;
        let generations = self.store_context.generations.as_ref();
        let snapshots = self.selected_workspace_snapshots();
        // The words of other files decide this answer, so a retained answer
        // depends on the whole language scope.
        self.record_reads(|sink| sink.push(self.scope_read_key()));
        let read = match query {
            MalformedNameQuery::Terminals(terminals) => {
                let found = terminal_words(spec, terminals);
                if found.always {
                    store
                        .malformed_blobs(&snapshots, &langs, generations, cancellation)
                        .map_err(|error| error.context("reading malformed files for a name"))
                } else {
                    let words: Vec<&str> = found.words.iter().map(String::as_str).collect();
                    store
                        .malformed_blobs_with_words(
                            &snapshots,
                            &langs,
                            generations,
                            &words,
                            cancellation,
                        )
                        .map_err(|error| error.context("reading the words of malformed files"))
                }
            }
            // A pattern with no required literal admits every file: no words
            // are needed, so none are decoded.
            MalformedNameQuery::Patterns(None, _) => store
                .malformed_blobs(&snapshots, &langs, generations, cancellation)
                .map_err(|error| error.context("reading malformed files for a pattern")),
            MalformedNameQuery::Patterns(Some(literals), _) => {
                match store.malformed_blob_vocabulary(&snapshots, &langs, generations, cancellation)
                {
                    Ok(vocabulary) => {
                        match admitted_blobs(spec, literals, vocabulary, cancellation) {
                            Some(blobs) => Ok(blobs),
                            None => return MalformedNameOutcome::Cancelled,
                        }
                    }
                    Err(error) => Err(error.context("reading the vocabulary of malformed files")),
                }
            }
        };
        let blobs: Vec<BlobKey> = match read {
            Ok(blobs) => blobs,
            Err(_) if cancellation.is_cancelled() => return MalformedNameOutcome::Cancelled,
            Err(error) => {
                self.record_store_error(error);
                return MalformedNameOutcome::Unavailable;
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        run_witness_hook(self.project.root(), MalformedWitnessStage::AfterStoreRead);
        if cancellation.is_cancelled() {
            return MalformedNameOutcome::Cancelled;
        }

        let snapshot = self.live_snapshot();
        let mut witnesses: Vec<ProjectFile> = Vec::new();
        for blob in blobs {
            if cancellation.is_cancelled() {
                return MalformedNameOutcome::Cancelled;
            }
            for (index, file) in snapshot.paths_for_oid(blob.oid).iter().enumerate() {
                if is_cancelled_at_checkpoint(Some(cancellation), index) {
                    return MalformedNameOutcome::Cancelled;
                }
                let Some(file) = self.rebase_live_file_to_project_root(file) else {
                    continue;
                };
                if Some(blob.variant) != self.selected_parse_variant(&file)
                    || self.adapter.storage_language_key_for_file(&file) != blob.lang
                    || snapshot.validated_oid_for_path(&file) != Some(blob.oid)
                {
                    continue;
                }
                witnesses.push(file);
            }
        }
        // An anchored lookup reads the same inventory and filters afterwards:
        // the read costs the malformed blobs of the cache, none on a healthy
        // store, so pushing the anchor into SQL would save nothing worth a
        // second statement shape. A live file is another matter: reading its
        // facts costs a parse, so the files the question cannot be about (the
        // wrong anchor, a path the search drops) are filtered out first.
        let admits_file: &dyn Fn(&ProjectFile) -> bool = match query {
            MalformedNameQuery::Patterns(_, admits_file) => *admits_file,
            MalformedNameQuery::Terminals(_) => &|_| true,
        };
        let relevant =
            |file: &ProjectFile| admits_file(file) && anchor.is_none_or(|anchor| file == anchor);
        match self.malformed_live_files(&snapshot, &dirty, &relevant, cancellation) {
            Some(files) => witnesses.extend(files),
            None => return MalformedNameOutcome::Cancelled,
        }
        witnesses.retain(|file| relevant(file));
        match witnesses.into_iter().min() {
            Some(file) => MalformedNameOutcome::Witness(file),
            None => MalformedNameOutcome::NoWitness,
        }
    }

    /// Dirty and overlay files of this language whose parse recovered a region
    /// or is not proven complete, among the `relevant` ones. Persisted words
    /// cannot speak for them. A dirty file is judged from its captured state;
    /// an overlay file from the structural facts of the blob the
    /// snapshot captured. One whose source now names another blob, or whose
    /// facts are unavailable (an empty file, an overlong line), is not proven
    /// complete either, so it counts. The cheap filters (ownership, relevance, identity)
    /// run before any facts are read, and nothing here retries or publishes a
    /// dirty file. `None` when the request was cancelled before, or while, the
    /// last file was inspected.
    fn malformed_live_files(
        &self,
        snapshot: &crate::analyzer::store::liveness::LiveSnapshot,
        dirty: &super::DirtyQueryView,
        relevant: &dyn Fn(&ProjectFile) -> bool,
        cancellation: &CancellationToken,
    ) -> Option<Vec<ProjectFile>> {
        if dirty.is_empty() && !snapshot.has_overlay_paths() {
            return Some(Vec::new());
        }
        let mut malformed: HashSet<ProjectFile> = HashSet::new();
        for (key, state) in dirty.iter() {
            if cancellation.is_cancelled() {
                return None;
            }
            let Some(file) = self.admitted_dirty_file(key, snapshot, relevant) else {
                continue;
            };
            // The answer now rests on an unpersisted state, like every other
            // reader of a dirty entry.
            self.observe_dirty_file_state(state, Self::dirty_parse_incomplete_detail);
            if dirty_state_may_have_lost_declarations(state) {
                malformed.insert(file);
            }
        }
        for file in snapshot.overlay_files().iter() {
            if cancellation.is_cancelled() {
                return None;
            }
            if !self.adapter_owns_file(file, snapshot)
                || !relevant(file)
                || malformed.contains(file)
            {
                continue;
            }
            // The facts must describe the raw blob the snapshot captured. The
            // prepared source retains that identity beside its lossily decoded
            // text. Source read later can name another blob (the file changed on
            // disk), and its facts cannot clear this one.
            let captured = snapshot.oid_for_path(file);
            let facts = self
                .resolve_prepared_source_unbounded(file)
                .filter(|prepared| captured == Some(prepared.oid))
                .map(|prepared| {
                    self.structural_facts_limited(
                        file,
                        prepared.snapshot.source(),
                        usize::MAX,
                        Some(cancellation),
                    )
                });
            if !matches!(facts, Some(StructuralFactsLimitedOutcome::Available { facts, .. }) if facts.recovered_regions().is_empty())
            {
                malformed.insert(file.clone());
            }
        }
        // A cancellation that arrived during the last read must not pass for
        // a complete walk.
        (!cancellation.is_cancelled()).then(|| malformed.into_iter().collect())
    }
}

/// Whether the parse a dirty state retained may have lost declarations to error
/// recovery: it did not complete, it is not proven complete, it recovered a
/// region, or it carries no canonical facts to say it did not.
fn dirty_state_may_have_lost_declarations(state: &FileState) -> bool {
    !state.parse_complete
        || state.completeness != ParseCompleteness::Complete
        || state
            .source_facts
            .as_ref()
            .is_none_or(|facts| !facts.structural.recovered_regions().is_empty())
}

/// Where a test can act while a witness is being computed.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MalformedWitnessStage {
    /// The dirty entries are captured; the persisted read has not started.
    AfterDirtyCapture,
    /// The persisted read is finished; the dirty entries are not yet merged.
    AfterStoreRead,
}

#[cfg(any(test, feature = "test-support"))]
type MalformedWitnessHook = Box<dyn FnMut(MalformedWitnessStage) + Send>;

#[cfg(any(test, feature = "test-support"))]
static MALFORMED_WITNESS_HOOKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, MalformedWitnessHook>>,
> = std::sync::LazyLock::new(Default::default);

/// The registry lock, held only to insert, take or remove a hook. A hook runs
/// with the lock released, so a failing assertion inside it unwinds as an
/// ordinary test failure instead of poisoning the registry for other tests.
#[cfg(any(test, feature = "test-support"))]
fn witness_hooks() -> std::sync::MutexGuard<
    'static,
    std::collections::HashMap<std::path::PathBuf, MalformedWitnessHook>,
> {
    MALFORMED_WITNESS_HOOKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(any(test, feature = "test-support"))]
fn run_witness_hook(root: &std::path::Path, stage: MalformedWitnessStage) {
    let Some(mut hook) = witness_hooks().remove(root) else {
        return;
    };
    hook(stage);
    witness_hooks().insert(root.to_path_buf(), hook);
}

/// Run `run` with `hook` called at each [`MalformedWitnessStage`] of every
/// witness computed for a project rooted at `root`, so a test can publish a
/// dirty file in the middle of one (#21856). Process-global and keyed by root,
/// because a test owns its root.
#[cfg(any(test, feature = "test-support"))]
pub fn with_malformed_witness_hook_for_test<T>(
    root: &std::path::Path,
    hook: impl FnMut(MalformedWitnessStage) + Send + 'static,
    run: impl FnOnce() -> T,
) -> T {
    struct Restore(std::path::PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            witness_hooks().remove(&self.0);
        }
    }
    let previous = witness_hooks().insert(root.to_path_buf(), Box::new(hook));
    assert!(previous.is_none(), "one witness hook per root at a time");
    let _restore = Restore(root.to_path_buf());
    run()
}
