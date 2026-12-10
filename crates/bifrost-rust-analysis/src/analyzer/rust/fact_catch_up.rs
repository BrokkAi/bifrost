//! Bringing the persisted Rust facts up to date before a usage query reads
//! them.
//!
//! A usage answer is composed from the `rust_*` fact rows of live blobs, so a
//! live file whose blob carries no rows is not merely slow to answer -- it is
//! invisible.
//! Analysis persists those rows for every file it reconciles, so the gap is
//! narrow: a store write that failed and left a dirty in-memory state, or a
//! blob that reached the live set without ever being persisted.
//!
//! The policy is IntelliJ's small-change lazy catch-up (research report section
//! 5.2, `ChangedFilesCollector.ensureUpToDateAsync`, whose own threshold is
//! twenty): below [`RUST_FACT_CATCH_UP_INLINE_LIMIT`] files, re-parse and
//! persist them on the querying thread, so a single-file edit never surfaces a
//! readiness state at all; at or above it, hand the batch to the dedicated
//! build pool and report the readiness probe false until it drains.
//!
//! There is no index to build here, which is the whole point: the "warm" is
//! this same catch-up, and on a healthy workspace it finds nothing to do.

use std::sync::Mutex;

use brokk_bifrost_core::analyzer::pool_memo::PoolSafeMemo;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::pool_memo::spawn_on_dedicated_build_pool;
use brokk_bifrost_rust::graph_support::RustCargoRouteError;

use crate::analyzer::rust::RustAnalyzer;

/// The changed-file count at which catch-up stops being inline work.
///
/// Twenty is IntelliJ's own boundary between "bring these up to date on the
/// asking thread" and "hand this to the background pass". Below it a query
/// blocks for a handful of re-parses, which is cheaper than the round trip a
/// caller would need to discover it should wait.
pub(crate) const RUST_FACT_CATCH_UP_INLINE_LIMIT: usize = 20;

/// One analyzer generation's catch-up state.
///
/// Lives behind an `Arc` on [`RustAnalyzer`] and is created fresh by `update` /
/// `update_all`, like every other cache there: a new generation has a new live
/// file set, so its catch-up question is a new question.
pub(crate) struct RustFactCatchUp {
    /// Single-flight for the scan plus whatever it decides to do. A
    /// `PoolSafeMemo` because a usage query reaches this from inside its own
    /// rayon fan-out, where blocking on a builder can deadlock the pool
    /// (issue #549); the pool-safe rule there is a duplicate serial run, which
    /// for this side-effecting work costs at most a repeated parse of the same
    /// files and cannot produce a wrong row.
    settled: PoolSafeMemo<()>,
    /// Completing a scheduling attempt is not proof that publication succeeded.
    readiness: Mutex<RustFactReadiness>,
    /// Test hook: a deferred batch waits here before it runs, so a test can
    /// observe the probe in its false state without a sleep. Follows the
    /// injection hooks the persistence path already carries
    /// (`should_inject_preparation_failure_for_test`).
    #[cfg(test)]
    gate: std::sync::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    /// Test receipt: set when the deferred batch returns, after publication
    /// verified or failed, so a test joins the batch instead of polling a
    /// wall-clock deadline (#15383).
    #[cfg(test)]
    drained: std::sync::Mutex<bool>,
    #[cfg(test)]
    drain_signal: std::sync::Condvar,
}

#[derive(Clone, Debug)]
enum RustFactReadiness {
    Unverified,
    Pending,
    Ready,
    Unavailable(brokk_bifrost_analysis::analyzer::store::StoreError),
}

impl RustFactCatchUp {
    pub(crate) fn new() -> Self {
        Self {
            settled: PoolSafeMemo::new(),
            readiness: Mutex::new(RustFactReadiness::Unverified),
            #[cfg(test)]
            gate: std::sync::Mutex::new(None),
            #[cfg(test)]
            drained: std::sync::Mutex::new(false),
            #[cfg(test)]
            drain_signal: std::sync::Condvar::new(),
        }
    }
}

/// Signals the test receipt when the deferred catch-up closure returns,
/// including when publication panics, so the test observes the failed
/// transition instead of waiting forever.
#[cfg(test)]
struct DeferredCatchUpReceipt<'a>(&'a RustFactCatchUp);

#[cfg(test)]
impl Drop for DeferredCatchUpReceipt<'_> {
    fn drop(&mut self) {
        *self
            .0
            .drained
            .lock()
            .expect("catch-up drainage receipt poisoned") = true;
        self.0.drain_signal.notify_all();
    }
}

impl RustAnalyzer {
    /// A live declaration can be visible before its content-addressed source
    /// facts have been published. Repair only the requested file before a
    /// structured declaration-property read depends on those rows.
    pub(crate) fn ensure_rust_declaration_facts_published(
        &self,
        file: &ProjectFile,
        generation: brokk_bifrost_analysis::analyzer::store::GenerationId,
        key: &brokk_bifrost_core::gitblob::BlobKey,
    ) -> Result<(), RustCargoRouteError> {
        if self.selected_rust_source(file)? != (generation, key.clone()) {
            return Err(RustCargoRouteError::Unavailable);
        }
        let missing = self
            .rust_files_without_facts_among(std::slice::from_ref(file))
            .map_err(|error| {
                self.inner.record_store_error(
                    error.context("probing Rust declaration-property publication"),
                );
                RustCargoRouteError::Unavailable
            })?;
        if missing.is_empty() {
            return Ok(());
        }

        self.inner.persist_live_blobs(&missing);
        if self.selected_rust_source(file)? != (generation, key.clone()) {
            return Err(RustCargoRouteError::Unavailable);
        }
        let still_missing = self
            .rust_files_without_facts_among(&missing)
            .map_err(|error| {
                self.inner.record_store_error(
                    error.context("verifying Rust declaration-property publication"),
                );
                RustCargoRouteError::Unavailable
            })?;
        if !still_missing.is_empty() {
            self.inner.record_store_error(brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                "Rust declaration-property catch-up could not publish live files: {still_missing:?}"
            )));
            return Err(RustCargoRouteError::Unavailable);
        }
        // The requested source is repaired, but the summary reconciliation
        // below covers the workspace. Its input contract requires every live
        // Rust source to have facts, not just the file this read requested.
        // Probe only on this repair path; ordinary declaration reads do not
        // need a workspace-wide readiness check.
        let remaining = self.rust_files_without_facts().map_err(|error| {
            self.inner.record_store_error(
                error.context("verifying Rust workspace facts before summary repair"),
            );
            RustCargoRouteError::Unavailable
        })?;
        if !remaining.is_empty() {
            self.inner.record_store_error(
                brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                    "Rust summary repair requires published facts for all live files: {remaining:?}"
                )),
            );
            return Err(RustCargoRouteError::Unavailable);
        }
        self.inner.rederive_rust_summaries_after_live_repair();
        Ok(())
    }

    /// Ensure every live Rust file's blob carries fact rows before a query
    /// reads them. Runs at most once per analyzer generation.
    ///
    /// Called by explicit background preparation, never by a route read.
    /// Repeated preparation retains and reports a prior publication failure.
    pub(crate) fn ensure_rust_facts_caught_up(&self) {
        self.fact_catch_up.settled.get_or_build(
            || self.run_rust_fact_catch_up(),
            || self.run_rust_fact_catch_up(),
        );
        self.report_rust_fact_catch_up_failure();
    }

    /// [`Self::ensure_rust_facts_caught_up`], but the repair and the summary
    /// rederivation it causes have committed when this returns, however many
    /// files are missing: nothing it starts outlives the call. The hosted
    /// resident server runs it before it installs a snapshot, so no repair
    /// publishes while a later read runs (#15007).
    pub(crate) fn ensure_rust_facts_caught_up_to_completion(&self) {
        self.fact_catch_up.settled.get_or_build(
            || self.run_rust_fact_catch_up_to_completion(),
            || self.run_rust_fact_catch_up_to_completion(),
        );
        self.report_rust_fact_catch_up_failure();
    }

    fn report_rust_fact_catch_up_failure(&self) {
        if let RustFactReadiness::Unavailable(error) = &*self
            .fact_catch_up
            .readiness
            .lock()
            .expect("Rust fact readiness lock poisoned")
        {
            self.inner.record_store_error(error.clone());
        }
    }

    /// Whether this generation's live facts have been verified as published.
    /// An unverified generation, pending repair, or failed repair is not ready.
    ///
    /// This is what `get_active_workspace` reports as `usage_index_ready`.
    pub(crate) fn rust_usage_facts_ready(&self) -> bool {
        matches!(
            *self
                .fact_catch_up
                .readiness
                .lock()
                .expect("Rust fact readiness lock poisoned"),
            RustFactReadiness::Ready
        )
    }

    /// A route reader checked the same exact live publication as preparation.
    /// This verifies an initially unknown generation without starting repair;
    /// it does not override an explicit pending or failed preparation.
    pub(crate) fn note_rust_publication_verified(&self) {
        let mut readiness = self
            .fact_catch_up
            .readiness
            .lock()
            .expect("Rust fact readiness lock poisoned");
        if matches!(*readiness, RustFactReadiness::Unverified) {
            *readiness = RustFactReadiness::Ready;
        }
    }

    /// Whether catch-up has settled and verified publication for this generation.
    pub(crate) fn rust_usage_facts_warm(&self) -> bool {
        self.fact_catch_up.settled.is_ready() && self.rust_usage_facts_ready()
    }

    /// Run the catch-up now, from a background warm.
    ///
    /// The v1 counterpart built a seventeen-map workspace index here, which on
    /// a large workspace took minutes and 10.8 GB (#1758). Under v2 there is
    /// nothing to build: analysis already wrote the rows, so a warm start's
    /// only job is to notice the files it did not write.
    pub fn warm_usage_facts(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = brokk_bifrost_core::profiling::scope("RustAnalyzer::warm_usage_facts");
            self.ensure_rust_facts_caught_up();
        })
    }

    /// [`Self::warm_usage_facts`] to completion; see
    /// [`Self::ensure_rust_facts_caught_up_to_completion`].
    pub fn warm_usage_facts_to_completion(&self) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let _scope = brokk_bifrost_core::profiling::scope(
                "RustAnalyzer::warm_usage_facts_to_completion",
            );
            self.ensure_rust_facts_caught_up_to_completion();
        })
    }

    /// Scan for live blobs without fact rows and apply the threshold policy.
    fn run_rust_fact_catch_up(&self) {
        let _scope = brokk_bifrost_core::profiling::scope("RustAnalyzer::rust_fact_catch_up");
        let Some(stale) = self.rust_fact_catch_up_probe() else {
            return;
        };
        if stale.len() < RUST_FACT_CATCH_UP_INLINE_LIMIT {
            self.publish_rust_fact_catch_up(&stale);
            return;
        }
        let scheduled_at = std::time::Instant::now();
        let analyzer = self.clone();
        spawn_on_dedicated_build_pool(move || {
            brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                // Queue delay and publication duration are separate spans: a
                // large "queued" value is worker starvation, while a large END
                // value is a slow catch-up (#15383).
                let queued = scheduled_at.elapsed();
                #[cfg(test)]
                {
                    let gate = analyzer
                        .fact_catch_up
                        .gate
                        .lock()
                        .expect("catch-up gate poisoned")
                        .clone();
                    if let Some(gate) = gate {
                        gate.wait();
                    }
                }
                #[cfg(test)]
                let _receipt = DeferredCatchUpReceipt(&analyzer.fact_catch_up);
                let _scope = brokk_bifrost_core::profiling::scope_with(|| {
                    format!("RustAnalyzer::rust_fact_catch_up_deferred (queued {queued:?})")
                });
                analyzer.publish_rust_fact_catch_up(&stale);
            })
        });
    }

    fn run_rust_fact_catch_up_to_completion(&self) {
        let _scope = brokk_bifrost_core::profiling::scope("RustAnalyzer::rust_fact_catch_up");
        if let Some(stale) = self.rust_fact_catch_up_probe() {
            self.publish_rust_fact_catch_up(&stale);
        }
    }

    fn publish_rust_fact_catch_up(&self, stale: &[ProjectFile]) {
        self.inner.persist_live_blobs(stale);
        self.verify_rust_fact_catch_up();
    }

    /// The live files to repair, or `None` when catch-up is already settled:
    /// nothing missing (ready) or a failed probe (unavailable).
    fn rust_fact_catch_up_probe(&self) -> Option<Vec<ProjectFile>> {
        self.set_rust_fact_readiness(RustFactReadiness::Pending);
        let stale = match self.rust_files_without_facts() {
            Ok(stale) => stale,
            // The probe is the only thing that can say which live blobs lack
            // rows, so a failed probe is not "nothing to catch up" -- reporting
            // it as such leaves the facts stale and the answer silently
            // incomplete (#2325). Record it on the request boundary that
            // already inspects store failures before presenting a successful
            // response, and catch nothing up.
            Err(error) => {
                let error = error.context("rust fact catch-up live-blob probe");
                self.set_rust_fact_readiness(RustFactReadiness::Unavailable(error.clone()));
                self.inner.record_store_error(error);
                return None;
            }
        };
        if stale.is_empty() {
            self.set_rust_fact_readiness(RustFactReadiness::Ready);
            return None;
        }
        Some(stale)
    }

    fn set_rust_fact_readiness(&self, readiness: RustFactReadiness) {
        *self
            .fact_catch_up
            .readiness
            .lock()
            .expect("Rust fact readiness lock poisoned") = readiness;
    }

    /// Persistence may skip content that no longer matches its live identity.
    /// Only the publication probe, never completion of the worker, proves ready.
    fn verify_rust_fact_catch_up(&self) {
        let error = match self.rust_files_without_facts() {
            Ok(stale) if stale.is_empty() => {
                // Every live file has published facts, so every unit member can
                // publish the surface coordinates the summary writer needs.
                // Derive the summaries the repair withdrew before reporting the
                // generation ready.
                self.inner.rederive_rust_summaries_after_live_repair();
                self.set_rust_fact_readiness(RustFactReadiness::Ready);
                return;
            }
            Ok(stale) => brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                "Rust fact catch-up could not publish live files: {stale:?}"
            )),
            Err(error) => error.context("verifying Rust fact catch-up publication"),
        };
        self.set_rust_fact_readiness(RustFactReadiness::Unavailable(error.clone()));
        self.inner.record_store_error(error);
    }

    /// The live Rust files whose current blob carries no persisted facts.
    ///
    /// Indexed batch queries against the store, never a parse. The frozen live
    /// inventory includes incomplete publications; the display-oriented analyzed
    /// file listing would filter out exactly the missing metadata we must repair.
    ///
    /// Catch-up owns the workspace question: it repairs every live file, so it
    /// must ask about every live file. A query's preflight asks
    /// [`Self::rust_files_without_facts_among`] instead.
    #[doc(hidden)]
    pub fn rust_files_without_facts(
        &self,
    ) -> Result<Vec<ProjectFile>, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let mounts = self
            .inner
            .live_file_mounts_for_fact_publication_while(&|| true)
            .expect("uninterrupted Rust publication probe");
        self.rust_mounts_without_facts(mounts)
    }

    /// Which of `request_files` carry no persisted Rust facts.
    ///
    /// This is the per-request form of [`Self::rust_files_without_facts`], and
    /// it is what a `usage_graph` preflight asks. A request resolves the files
    /// it named, so a file it never named can neither contribute an edge nor
    /// withhold one, and reading the whole workspace to decide a rooted
    /// request's availability was both a workspace-sized read on every request
    /// and a wrong answer: one factless blob anywhere marked the whole Rust
    /// pass unavailable and cost the request every Rust edge.
    ///
    /// The store read is the same `blobs_with_rust_facts` set membership
    /// restricted to these files' blobs. It stays one statement per 400 oids
    /// rather than an indexed seek per file because the probe is already a
    /// batch of index seeks over `rust_published_fact_blobs`' primary key: a
    /// rooted request of a handful of files issues exactly one statement, and
    /// per-file statements would only add round trips.
    ///
    /// A file with no live blob is not a publication failure. It is the
    /// missing-source case `RustAnalyzer::selected_rust_source` reports when
    /// the projection reaches it, and a file of another language never had a
    /// Rust blob to begin with.
    pub(crate) fn rust_files_without_facts_among(
        &self,
        request_files: &[ProjectFile],
    ) -> Result<Vec<ProjectFile>, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let snapshot = self.inner.live_path_snapshot();
        let mounts = request_files
            .iter()
            .filter(|file| {
                brokk_bifrost_core::analyzer::common::language_for_file(file)
                    == brokk_bifrost_core::analyzer::model::Language::Rust
            })
            .filter_map(|file| snapshot.oid_for_path(file).map(|oid| (file.clone(), oid)))
            .collect();
        self.rust_mounts_without_facts(mounts)
    }

    /// The parseable members of `mounts` whose blob is absent from the current
    /// Rust publication witness. Sources the publisher intentionally skips are
    /// reported as structurally unavailable, not scheduled for futile catch-up.
    fn rust_mounts_without_facts(
        &self,
        mounts: Vec<(ProjectFile, git2::Oid)>,
    ) -> Result<Vec<ProjectFile>, brokk_bifrost_analysis::analyzer::store::StoreError> {
        let oids: Vec<git2::Oid> = mounts.iter().map(|(_, oid)| *oid).collect();
        let generation = self
            .inner
            .language_generation("rust")
            .expect("Rust analyzer has a Rust storage generation");
        let present = self.analyzer_store().blobs_with_rust_facts(
            &brokk_bifrost_core::gitblob::BlobKey::unvaried(git2::Oid::zero(), "rust"),
            generation,
            &oids,
        )?;
        let mut missing = Vec::new();
        for (file, oid) in mounts {
            if present.contains(&oid)
                || self
                    .inner
                    .record_structure_unavailable_if_unparseable(&file, oid)
            {
                continue;
            }
            missing.push(file);
        }
        Ok(missing)
    }

    /// Test hook: hold the next deferred batch until the returned barrier is
    /// released, so the false state of the readiness probe is observable
    /// without a timing assumption.
    #[cfg(test)]
    pub(crate) fn hold_rust_fact_catch_up_for_test(&self) -> std::sync::Arc<std::sync::Barrier> {
        let gate = std::sync::Arc::new(std::sync::Barrier::new(2));
        *self
            .fact_catch_up
            .gate
            .lock()
            .expect("catch-up gate poisoned") = Some(std::sync::Arc::clone(&gate));
        *self
            .fact_catch_up
            .drained
            .lock()
            .expect("catch-up drainage receipt poisoned") = false;
        gate
    }

    /// Test hook: block until the deferred catch-up batch returns. There is no
    /// elapsed-time bound; a batch that is genuinely blocked trips nextest's
    /// hang detector, while host load only delays the wait (#15383).
    #[cfg(test)]
    pub(crate) fn wait_rust_fact_catch_up_drained_for_test(&self) {
        let mut drained = self
            .fact_catch_up
            .drained
            .lock()
            .expect("catch-up drainage receipt poisoned");
        while !*drained {
            drained = self
                .fact_catch_up
                .drain_signal
                .wait(drained)
                .expect("catch-up drainage receipt poisoned");
        }
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::rust::fact_catch_up::*;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use std::collections::BTreeSet;

    fn project_with_config(
        files: &[(String, String)],
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
    ) -> (tempfile::TempDir, RustAnalyzer) {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        for (rel, body) in files {
            ProjectFile::new(root.clone(), rel)
                .write(body)
                .expect("write fixture file");
        }
        let analyzer = RustAnalyzer::new_with_config(
            std::sync::Arc::new(TestProject::new(root, Language::Rust)),
            config,
        );
        // Force the analysis pass that persists the per-file fact rows.
        let _ = analyzer.get_analyzed_files();
        (temp, analyzer)
    }

    fn workspace_of(
        size: usize,
    ) -> (
        crate::analyzer::rust::test_support::CertifiedFixture,
        RustAnalyzer,
    ) {
        crate::analyzer::rust::test_support::certified_project(&workspace_files(size))
    }

    fn importers(analyzer: &RustAnalyzer) -> brokk_bifrost_core::hash::HashSet<ProjectFile> {
        let lib = ProjectFile::new(analyzer.project().root().to_path_buf(), "src/lib.rs");
        let target = analyzer
            .declarations(&lib)
            .into_iter()
            .find(|declaration| declaration.identifier() == "Widget")
            .expect("Widget declaration");
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        brokk_bifrost_rust::usage::usage_importers(
            analyzer,
            token,
            &brokk_bifrost_rust::usage::usage_binding_seeds(
                analyzer,
                token,
                &BTreeSet::from([target]),
            )
            .expect("published binding seeds"),
        )
        .expect("published usage importers")
    }

    fn workspace_files(size: usize) -> Vec<(String, String)> {
        let mut files = vec![(
            "src/lib.rs".to_string(),
            (0..size)
                .map(|index| format!("pub mod part{index};\n"))
                .collect::<String>()
                + "pub struct Widget;\n",
        )];
        for index in 0..size {
            files.push((
                format!("src/part{index}.rs"),
                format!("use crate::Widget;\npub fn take{index}(_: Widget) {{}}\n"),
            ));
        }
        files
    }

    /// Parse pools persist per language and thread count, and every build of
    /// that language shares them (#3751). At parallelism 1 a deferred catch-up
    /// and another Rust build share one parse worker, and under the
    /// repository's `BIFROST_PARALLELISM=1`
    /// the dedicated build pool running the catch-up has one worker too. Had
    /// parsing moved onto that dedicated pool, the catch-up's producer would
    /// queue behind the catch-up that waits for it. The other build releases
    /// the catch-up from inside its own parse, so the two overlap on the one
    /// parse worker; both must finish.
    #[test]
    fn a_deferred_catch_up_persists_while_another_build_parses_at_parallelism_one() {
        use crate::analyzer::rust::RustAdapter;

        use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgressPhase;

        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
        use std::sync::atomic::{AtomicBool, Ordering};

        let config = AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        };
        let (_temp, analyzer) = project_with_config(
            &workspace_files(RUST_FACT_CATCH_UP_INLINE_LIMIT + 1),
            config.clone(),
        );
        let updated = analyzer.update_all();
        let _ = updated.get_analyzed_files();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");

        let gate = updated.hold_rust_fact_catch_up_for_test();
        updated.ensure_rust_facts_caught_up();
        assert!(
            !updated.rust_usage_facts_ready(),
            "a deferred batch must report a wait"
        );

        // One file keeps the other build's live-OID planning inline: a
        // larger batch plans on the dedicated pool, whose worker the held
        // catch-up occupies until the gate opens.
        let other_temp = tempfile::tempdir().expect("tempdir");
        let other_root = other_temp.path().canonicalize().expect("canonical root");
        ProjectFile::new(other_root.clone(), "src/lib.rs")
            .write("pub struct App;\n")
            .expect("write Rust fixture");
        let released = AtomicBool::new(false);
        let other_gate = std::sync::Arc::clone(&gate);
        let other_build = std::thread::spawn(move || {
            let other = TreeSitterAnalyzer::new_with_config_and_progress(
                std::sync::Arc::new(TestProject::new(other_root, Language::Rust)),
                RustAdapter::for_tests(),
                config,
                move |event| {
                    if event.phase == BuildProgressPhase::Parse
                        && !released.swap(true, Ordering::SeqCst)
                    {
                        other_gate.wait();
                    }
                },
            );
            other.get_analyzed_files().len()
        });

        let analyzed = other_build.join().expect("the other build finished");
        assert_eq!(analyzed, 1, "the other build indexed its one file");
        // Join the deferred batch's completion receipt rather than polling a
        // wall-clock deadline that measured the host under load (#14777,
        // #15383). A batch that is genuinely prevented from draining now trips
        // nextest's hang detector instead of failing a loaded test.
        updated.wait_rust_fact_catch_up_drained_for_test();
        assert!(
            updated.rust_usage_facts_ready(),
            "the deferred batch must verify publication before it drains"
        );
        assert!(
            updated
                .rust_files_without_facts()
                .expect("live-blob probe")
                .is_empty(),
            "the deferred batch persisted every stale file"
        );
    }

    /// A failed live-blob probe is not an empty catch-up set. Before #2325 the
    /// probe swallowed its store error and answered "no file needs catching
    /// up", so a damaged cache left every Rust usage answer quietly composed
    /// from stale facts and reported success.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "861fb5ee15c3: a failed Rust live-blob probe hid stale fact rows as an empty catch-up set"
    )]
    fn a_failed_live_blob_probe_reports_the_failure_instead_of_an_empty_catch_up_set() {
        let (_temp, analyzer) = workspace_of(1);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .drop_rust_modules_table_for_test();

        assert!(
            analyzer.rust_files_without_facts().is_err(),
            "a failed probe must not answer with an empty stale set"
        );

        let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
        analyzer.warm_usage_facts();
        let error = scope
            .store_error()
            .expect("a failed catch-up probe must reach the request boundary");
        drop(scope);
        assert!(
            error
                .to_string()
                .contains("rust fact catch-up live-blob probe"),
            "the recorded failure must name the probe: {error}"
        );
        assert!(!analyzer.rust_usage_facts_ready());
        assert!(!analyzer.rust_usage_facts_warm());
    }

    #[test]
    fn skipped_changed_content_does_not_become_ready_when_catch_up_finishes() {
        let (_temp, analyzer) = workspace_of(1);
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            analyzer.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");
        let file = ProjectFile::new(analyzer.project().root(), "src/part0.rs");
        file.write("pub fn changed_after_indexing() {}\n")
            .expect("change bytes without changing the live snapshot");
        let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
        analyzer.warm_usage_facts();
        let error = scope
            .store_error()
            .expect("unpublished content must be reported");
        assert!(
            error.to_string().contains("could not publish live files"),
            "{error}"
        );
        assert!(error.to_string().contains("part0.rs"), "{error}");
        assert!(!analyzer.rust_usage_facts_ready());
        assert!(!analyzer.rust_usage_facts_warm());
        assert!(analyzer.rust_files_without_facts().unwrap().contains(&file));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#549: Rust usage fact catch-up failed to repair stale rows below the inline threshold"
    )]
    fn a_below_threshold_catch_up_runs_inline_and_never_reports_a_wait() {
        let (_temp, analyzer) = workspace_of(1);
        let part = ProjectFile::new(analyzer.project().root().to_path_buf(), "src/part0.rs");
        assert!(importers(&analyzer).contains(&part));

        let updated = analyzer.update_all();
        let _ = updated.get_analyzed_files();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");
        let stale = updated.rust_files_without_facts().expect("live-blob probe");
        assert_eq!(stale.len(), 2, "both files lost their rows: {stale:?}");

        assert!(
            !updated.rust_usage_facts_ready(),
            "publication is not yet verified"
        );
        updated.warm_usage_facts();
        assert!(
            importers(&updated).contains(&part),
            "the query answers from rows the catch-up restored"
        );
        assert!(updated.rust_usage_facts_ready());
        assert!(updated.rust_usage_facts_warm());
        assert!(
            updated
                .rust_files_without_facts()
                .expect("live-blob probe")
                .is_empty(),
            "the catch-up set is empty afterwards"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#549: deferred Rust fact catch-up reported ready before background publication finished"
    )]
    fn an_above_threshold_catch_up_defers_and_reports_false_until_it_drains() {
        let (_temp, analyzer) = workspace_of(RUST_FACT_CATCH_UP_INLINE_LIMIT + 1);
        let part = ProjectFile::new(analyzer.project().root().to_path_buf(), "src/part0.rs");
        assert!(importers(&analyzer).contains(&part));

        let updated = analyzer.update_all();
        let _ = updated.get_analyzed_files();
        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
            updated.analyzer_store().as_ref(),
        )
        .delete_rust_facts_for_test("rust");
        let stale = updated.rust_files_without_facts().expect("live-blob probe");
        assert_eq!(
            stale.len(),
            RUST_FACT_CATCH_UP_INLINE_LIMIT + 2,
            "the completed build must lose every module witness: {stale:?}"
        );
        assert!(
            !updated.rust_usage_facts_ready(),
            "publication is not yet verified"
        );

        let gate = updated.hold_rust_fact_catch_up_for_test();
        updated.ensure_rust_facts_caught_up();
        assert!(
            !updated.rust_usage_facts_ready(),
            "a deferred batch must report a wait"
        );
        assert!(!updated.rust_usage_facts_warm());

        gate.wait();
        // Join the deferred batch's completion receipt rather than polling a
        // wall-clock deadline that measured the host under load (#14777,
        // #15383). A batch that is genuinely prevented from draining now trips
        // nextest's hang detector instead of failing a loaded test.
        updated.wait_rust_fact_catch_up_drained_for_test();
        assert!(
            updated.rust_usage_facts_ready(),
            "the deferred batch must verify publication before it drains"
        );
        assert!(updated.rust_usage_facts_warm());
        assert!(
            updated
                .rust_files_without_facts()
                .expect("live-blob probe")
                .is_empty(),
            "the deferred batch persisted every stale file"
        );
        assert!(importers(&updated).contains(&part));
    }
}
