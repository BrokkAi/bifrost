//! Deciding whether a recorded read set still holds on another workspace
//! (Milestone 2 of the impact-sliced `--diff-base` plan).
//!
//! The read ledger records what one evaluation unit read. This module answers
//! the only question that makes a recorded read set useful: does every one of
//! those inputs still denote the same content in the head workspace? A `Yes`
//! is what licenses reusing the unit's product without recomputing it; a `No`
//! names the key that moved and why.
//!
//! Three kinds of key need three different proofs, and each of them is exact
//! rather than approximate:
//!
//! * A [`ReadKey::File`] is proved by the head's own path map: the same
//!   workspace-relative path must resolve to the same blob in the same
//!   language.
//! * A [`ReadKey::Index`] is proved by [`ChangedFacts`], the set of index keys
//!   whose per-file published rows differ between the base and head. The set is built by the
//!   store's own row builders, so a key it holds is spelled exactly as the
//!   probe that reads it spells it.
//! * A [`ReadKey::Lookup`] cannot be proved from any per-file fact, because a
//!   cross-file answer moves when a file the reader never mentioned changes.
//!   It is proved by [`replay_lookup`]: re-running the same funnel on the head
//!   and comparing the answer digest the recording used.
//!
//! Everything else -- artifacts, scopes, models, policy, configuration, epoch
//! -- is an identity comparison against what the head publishes.

use crate::analyzer::i_analyzer::with_quiet_read_verification;
use crate::analyzer::semantic::read_ledger::{
    FactSubject, StoredSemanticIrPublicationAnswer, StoredSemanticIrPublicationQuestion,
    WorkspaceFactFamily,
};
use crate::analyzer::semantic::{StoredSemanticIrRead, classify};
use brokk_bifrost_resolution_api::store_residual_api::UpdateProjectionReadApi;
use git2::Oid;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::analyzer::canonical_hash::CanonicalHasher;
use crate::analyzer::invalidation::{DerivedArtifactId, DerivedArtifactKind, InvalidationReason};
use crate::analyzer::read_ledger::{
    IndexFamily, LookupKind, LookupQuestion, ReadKey, absent_declaration_facts_digest,
    absent_signature_metadata_digest,
};
use crate::analyzer::semantic::ids::StableDigest;
use crate::analyzer::semantic::read_ledger::{
    CertifiedDefinitionKind, DEFINITION_NORMALIZED_TAIL_VERSION,
};
use crate::analyzer::semantic::{
    CallSiteHandle, DispatchOracle, ProcedureHandle, SemanticBudget, SemanticRequest, SemanticWork,
    WorkspaceSemanticOracle,
};
use crate::analyzer::structural::index::StructuralIndexAcquisition;
use crate::analyzer::structural::provider::StructuralRecoveredInventoryOutcome;
use crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership;
use crate::analyzer::usages::call_relations::{CallRelationLimits, CallRelationService};
use crate::analyzer::usages::{DEFAULT_MAX_FILES, DEFAULT_MAX_USAGES, UsageFinder};
use crate::analyzer::workspace::WorkspaceAnalyzer;
use crate::analyzer::{AnalyzerQueryScope, CodeUnit, IAnalyzer, Language, ProjectFile, QueryScope};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateDeltaEvent {
    FullListing(Language),
    Admission {
        language: Language,
        requested: usize,
        validated: usize,
    },
    Decision {
        certified: bool,
        reason: &'static str,
    },
    Consulted {
        language: Language,
        keys: usize,
    },
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FORCE_FULL_UPDATE_DELTA: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static UPDATE_DELTA_EVENTS: std::cell::RefCell<Option<Vec<UpdateDeltaEvent>>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(any(test, feature = "test-support"))]
fn update_delta_event(event: UpdateDeltaEvent) {
    UPDATE_DELTA_EVENTS.with_borrow_mut(|events| {
        if let Some(events) = events {
            events.push(event);
        }
    });
}

/// Observe only this thread's update operation, without retaining endpoints.
#[cfg(any(test, feature = "test-support"))]
pub fn capture_update_delta<T>(run: impl FnOnce() -> T) -> (T, Vec<UpdateDeltaEvent>) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            UPDATE_DELTA_EVENTS.with_borrow_mut(|slot| *slot = None);
        }
    }
    UPDATE_DELTA_EVENTS.with_borrow_mut(|slot| {
        assert!(slot.is_none(), "update delta observer cannot nest");
        *slot = Some(Vec::new());
    });
    let _reset = Reset;
    let value = run();
    let events = UPDATE_DELTA_EVENTS.with_borrow_mut(|slot| slot.take().unwrap());
    (value, events)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn without_update_delta_observer<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(Option<Vec<UpdateDeltaEvent>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            UPDATE_DELTA_EVENTS.with_borrow_mut(|slot| *slot = self.0.take());
        }
    }
    let _restore = Restore(UPDATE_DELTA_EVENTS.with_borrow_mut(Option::take));
    run()
}

/// Run the reference leg through the unchanged full-comparison path.
#[cfg(any(test, feature = "test-support"))]
pub fn with_full_update_delta<T>(run: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            FORCE_FULL_UPDATE_DELTA.set(self.0);
        }
    }
    let _restore = Restore(FORCE_FULL_UPDATE_DELTA.replace(true));
    run()
}

/// One selected analyzed key replacement, including additions and removals.
#[derive(Debug)]
pub struct SelectedKeyTransition {
    pub file: ProjectFile,
    pub old: Option<crate::gitblob::BlobKey>,
    pub new: Option<crate::gitblob::BlobKey>,
}

#[derive(Debug, Default)]
pub struct UpdatePathEffects {
    pub affected: std::collections::BTreeSet<ProjectFile>,
    pub selected_keys: Vec<SelectedKeyTransition>,
}

/// Effects reported by a producer before the transaction's single decision.
#[derive(Debug)]
pub enum UpdateEffects {
    Paths(UpdatePathEffects),
    AllMayHaveChanged(&'static str),
    /// The producer rebuilt source selection beyond the supplied paths, or
    /// could not complete the source update. Path-local reuse is unavailable.
    UnboundedSources(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum UpdateUncertainty {
    DerivedEffects,
    SourcePaths,
}

impl UpdateEffects {
    pub fn no_changes() -> Self {
        Self::Paths(UpdatePathEffects::default())
    }

    // Hard-won: #13637: unverified ignore receipt visited unchanged language wrappers whose default report uncertified deltas
    /// Report `no_changes()` for a wrapper whose own cross-file update effects
    /// are not yet bounded (#13191) only when neither `changed_files` nor its
    /// inner `TreeSitterAnalyzer` observed any change for that language.
    pub fn no_changes_or_unreported(
        self,
        changed_files: &std::collections::BTreeSet<ProjectFile>,
    ) -> Self {
        match self {
            Self::Paths(paths)
                if changed_files.is_empty()
                    && paths.affected.is_empty()
                    && paths.selected_keys.is_empty() =>
            {
                Self::Paths(paths)
            }
            Self::Paths(_) => Self::AllMayHaveChanged("delegate did not report update effects"),
            other @ (Self::AllMayHaveChanged(_) | Self::UnboundedSources(_)) => other,
        }
    }

    pub fn combine(&mut self, other: Self) {
        match (&mut *self, other) {
            (Self::UnboundedSources(_), _) => {}
            (_, other @ Self::UnboundedSources(_)) => *self = other,
            (Self::Paths(paths), Self::Paths(additional)) => {
                paths.affected.extend(additional.affected);
                paths.selected_keys.extend(additional.selected_keys);
            }
            (Self::Paths(_), other @ Self::AllMayHaveChanged(_)) => *self = other,
            (Self::AllMayHaveChanged(_), _) => {}
        }
    }

    pub fn selected_paths(
        old: &dyn WorkspaceFactIndex,
        new: &dyn WorkspaceFactIndex,
        paths: std::collections::BTreeSet<ProjectFile>,
    ) -> Self {
        if paths.is_empty() {
            return Self::no_changes();
        }
        if !old.supports_analyzed_blob_projection() || !new.supports_analyzed_blob_projection() {
            return Self::AllMayHaveChanged("producer admission state is not frozen");
        }
        let files = paths.iter().cloned().collect::<Vec<_>>();
        let (Some(old), Some(new)) = (
            old.analyzed_blob_candidates(&files),
            new.analyzed_blob_candidates(&files),
        ) else {
            return Self::AllMayHaveChanged("selected-key transition unavailable");
        };
        let mut old = old
            .into_iter()
            .map(|candidate| (candidate.file, candidate.key))
            .collect::<HashMap<_, _>>();
        let mut new = new
            .into_iter()
            .map(|candidate| (candidate.file, candidate.key))
            .collect::<HashMap<_, _>>();
        let selected_keys = files
            .into_iter()
            .map(|file| SelectedKeyTransition {
                old: old.remove(&file),
                new: new.remove(&file),
                file,
            })
            .collect();
        Self::Paths(UpdatePathEffects {
            affected: paths,
            selected_keys,
        })
    }
}

/// The transaction's single decision, borrowing its exact two endpoints.
/// No producer or consumer can attach the paths to a different snapshot.
pub(crate) enum UpdateDecision<'a> {
    CertifiedDelta {
        base: &'a WorkspaceAnalyzer,
        head: &'a WorkspaceAnalyzer,
        prepared: Box<ChangedFacts>,
        analysis_epochs: HashMap<String, brokk_bifrost_store_api::snapshot::GenerationId>,
    },
    AllMayHaveChanged(&'static str),
}

/// Whether two generations' immutable memberships prove that no ignore input
/// changed between them: both observed `Ok`, and their listings carry the same
/// present witness. A missing witness, a different one, or any observation
/// that is not `Ok` is not proof, so the caller takes the full comparison.
pub(crate) fn ignore_inputs_unchanged(
    old: &GenerationWorkspaceMembership,
    new: &GenerationWorkspaceMembership,
) -> bool {
    use brokk_bifrost_core::analyzer::project::RetainedIgnoreObservation;
    matches!(old.ignore_observation(), RetainedIgnoreObservation::Ok)
        && matches!(new.ignore_observation(), RetainedIgnoreObservation::Ok)
        && matches!(
            (old.listing(), new.listing()),
            (Ok(old), Ok(new)) if old.same_ignore_witness(new)
        )
}

impl<'a> UpdateDecision<'a> {
    /// Whether this decision certified a bounded projection instead of taking
    /// the unchanged full comparison.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_certified(&self) -> bool {
        matches!(self, Self::CertifiedDelta { .. })
    }

    /// Decide whether the update's certified delta may stand in for the full
    /// comparison. Every read here is an optimization: a failure only selects
    /// `AllMayHaveChanged`, after which master's full path reads and records
    /// failures exactly as it does without this path. The advisory scope stops
    /// failures raised here at this boundary so they never reach, or fail, an
    /// enclosing request or policy context.
    pub(crate) fn decide(
        base: &'a WorkspaceAnalyzer,
        head: &'a WorkspaceAnalyzer,
        effects: UpdateEffects,
        read: &dyn UpdateProjectionReadApi,
        consulted: &HashMap<Language, Vec<ProjectFile>>,
    ) -> Self {
        let _bounded = AnalyzerQueryScope::for_advisory_read(base.analyzer());
        Self::decide_bounded(base, head, effects, read, consulted)
    }

    fn decide_bounded(
        base: &'a WorkspaceAnalyzer,
        head: &'a WorkspaceAnalyzer,
        effects: UpdateEffects,
        read: &dyn UpdateProjectionReadApi,
        consulted: &HashMap<Language, Vec<ProjectFile>>,
    ) -> Self {
        #[cfg(any(test, feature = "test-support"))]
        if FORCE_FULL_UPDATE_DELTA.get() {
            return Self::AllMayHaveChanged("differential reference");
        }
        let mut paths = match effects {
            UpdateEffects::Paths(paths) => paths,
            UpdateEffects::AllMayHaveChanged(reason) | UpdateEffects::UnboundedSources(reason) => {
                return Self::AllMayHaveChanged(reason);
            }
        };
        let transition_paths = paths
            .selected_keys
            .iter()
            .map(|transition| transition.file.clone())
            .collect::<HashSet<_>>();
        if paths
            .affected
            .iter()
            .any(|path| !transition_paths.contains(path))
        {
            return Self::AllMayHaveChanged("producer omitted selected-key transitions");
        }
        paths.affected.extend(transition_paths);
        // Both endpoints come from the immutable membership their own
        // generation observed, never from the live mutable project: a later
        // refill of the project's cache cannot certify an old generation. Each
        // listing's witness was fixed when it was captured, so equal present
        // witnesses prove the ignore inputs unchanged between the generations.
        if !ignore_inputs_unchanged(
            base.analyzer().generation_membership(),
            head.analyzer().generation_membership(),
        ) {
            return Self::AllMayHaveChanged("retained ignore observation unavailable");
        }
        if base.config() != head.config() || !identity_inputs_moved(base, head).is_empty() {
            return Self::AllMayHaveChanged("unreported identity effect");
        }
        let old_indexes = fact_indexes_by_language(base);
        let new_indexes = fact_indexes_by_language(head);
        if old_indexes
            .values()
            .chain(new_indexes.values())
            .any(|index| !index.supports_analyzed_blob_projection())
        {
            return Self::AllMayHaveChanged("language admission requires broad validation");
        }
        let (Some(old_store), Some(new_store)) = (base.store(), head.store()) else {
            return Self::AllMayHaveChanged("store authority unavailable");
        };
        if !std::sync::Arc::ptr_eq(old_store, new_store) {
            return Self::AllMayHaveChanged("store authority changed");
        }
        let mut generations = HashMap::default();
        for index in old_indexes.values().chain(new_indexes.values()) {
            let Some(selected) = index.projection_generations() else {
                return Self::AllMayHaveChanged("generation authority unavailable");
            };
            for (language, generation) in selected {
                if let Some(previous) = generations.insert(language.clone(), *generation)
                    && previous != *generation
                {
                    return Self::AllMayHaveChanged("generation selection changed");
                }
            }
        }
        for (language, generation) in &generations {
            if let Err(error) = read.require_epoch(language, *generation) {
                base.analyzer().record_query_failure(error);
                return Self::AllMayHaveChanged("generation authority failed");
            }
        }
        for (workspace, indexes) in [(base, &old_indexes), (head, &new_indexes)] {
            let _scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());

            for index in indexes.values() {
                let Some(snapshots) = index.projection_snapshots() else {
                    return Self::AllMayHaveChanged("selected snapshot authority unavailable");
                };
                for snapshot in snapshots.values() {
                    match read.selected_set_complete(snapshot) {
                        Ok(true) => {}
                        Ok(false) => {
                            return Self::AllMayHaveChanged("selected set completeness unknown");
                        }
                        Err(error) => {
                            workspace.analyzer().record_query_failure(error);
                            return Self::AllMayHaveChanged("selected set certificate unavailable");
                        }
                    }
                }
            }
        }
        let mut languages = old_indexes
            .keys()
            .chain(new_indexes.keys())
            .copied()
            .collect::<Vec<_>>();
        languages.sort();
        languages.dedup();
        let paths = languages
            .into_iter()
            .map(|language| (language, paths.affected.iter().cloned().collect()))
            .collect();
        let prepared = ChangedFacts::between_projection_in(base, head, &paths, consulted, read);
        if read.had_failure() || !prepared.is_complete() {
            return Self::AllMayHaveChanged("projection preparation failed");
        }
        Self::CertifiedDelta {
            base,
            head,
            prepared: Box::new(prepared),
            analysis_epochs: generations,
        }
    }

    pub(crate) fn changed_facts(
        self,
        base: &WorkspaceAnalyzer,
        head: &WorkspaceAnalyzer,
    ) -> ChangedFacts {
        match self {
            Self::CertifiedDelta {
                base: certified_base,
                head: certified_head,
                prepared,
                analysis_epochs,
            } => {
                assert!(std::ptr::eq(base, certified_base) && std::ptr::eq(head, certified_head));
                crate::profiling::note_with(|| {
                    format!(
                        "update_delta=CertifiedDelta epochs={}",
                        analysis_epochs.len()
                    )
                });
                #[cfg(any(test, feature = "test-support"))]
                update_delta_event(UpdateDeltaEvent::Decision {
                    certified: true,
                    reason: "certified",
                });
                *prepared
            }
            Self::AllMayHaveChanged(reason) => {
                #[cfg(any(test, feature = "test-support"))]
                update_delta_event(UpdateDeltaEvent::Decision {
                    certified: false,
                    reason,
                });
                crate::profiling::note_with(|| {
                    format!("update_delta=AllMayHaveChanged reason={reason}")
                });
                ChangedFacts::between(base, head)
            }
        }
    }
}

/// One candidate for request-local batched admission. Constructed by the same
/// owner that constructs the language's full analyzed listing.
#[doc(hidden)]
pub struct AnalyzedBlobCandidate {
    pub file: ProjectFile,
    pub key: crate::gitblob::BlobKey,
    pub authoritative: bool,
}

/// The producer side of the read ledger's per-file keys, for one language.
///
/// A `ReadKey::File` names a blob and a `ReadKey::Index` names a name-keyed
/// entry that some blob's facts published. Deciding whether either moved
/// between two workspaces needs both halves of that relation from the
/// analyzer that owns the language: which paths resolve to which blobs, and
/// which index keys one blob's facts contribute.
///
/// Reached through [`IAnalyzer::workspace_fact_indexes`], one per language,
/// exactly as `structural_fact_providers` reaches the per-language structural
/// providers.
/// The inputs one language's generation recorded (#15006). See
/// [`WorkspaceFactIndex::recorded_revision_inputs`].
#[derive(Debug, Clone, Default)]
pub struct RecordedRevisionInputs {
    /// Inputs that were present, each with the blob of the bytes the
    /// generation read: analyzed sources, sources whose admission was refused,
    /// and configuration inputs.
    pub present: Vec<(ProjectFile, Oid)>,
    /// Present configuration and signature inputs retained by this generation,
    /// each with the blob OID of the bytes the generation read.
    pub present_configuration: Vec<(ProjectFile, Oid)>,
    /// Configuration candidates the generation probed and found absent.
    pub absent: Vec<ProjectFile>,
    /// Package-identity configuration inputs retained as SHA-256 digests on
    /// the generation state (for example Go/Rust manifest identity digests).
    pub package_identity_digests: Vec<(ProjectFile, [u8; 32])>,
    /// Whether every external discovery read (Cargo home, ancestor
    /// configuration, including recorded absences) still matches, evaluated
    /// when this value was produced.
    pub external_unchanged: bool,
}

/// One language's analyzed-file listing, with the basis that lets a later
/// request reuse it (#14587).
#[doc(hidden)]
pub struct AnalyzedListing {
    pub files: Vec<ProjectFile>,
    /// Present only when the derivation was complete and rests on nothing a
    /// later request cannot re-check cheaply.
    pub retention: Option<std::sync::Arc<ListingRetention>>,
}

/// What one complete listing derivation rested on. A retained listing is
/// reused only while every part still holds: the live-path snapshot and the
/// in-place input epoch (checked in memory by
/// [`WorkspaceFactIndex::listing_basis_current`]) and the store (checked by
/// one batched [`crate::analyzer::store::AnalyzerStore::listing_fence`] for all
/// languages of a request).
#[doc(hidden)]
pub struct ListingRetention {
    /// Weak: a retained listing must not keep a closed analyzer's store (and
    /// its connections and write-ahead log) open for the life of the budget
    /// that holds the entry. A store that is gone is a miss.
    pub(crate) store: std::sync::Weak<crate::analyzer::store::AnalyzerStore>,
    /// Weak, so a retained listing never pins the path and OID maps of a
    /// snapshot a refresh has replaced: a released snapshot is a miss.
    pub(crate) snapshot: std::sync::Weak<crate::analyzer::store::liveness::LiveSnapshot>,
    pub(crate) input_epoch: u64,
    /// The project's analysis generation the derivation read under: a
    /// project-visible edit moves it without moving the live snapshot, and the
    /// derivation's reads are only those of the generation it saw.
    pub(crate) project_generation: u64,
    /// Every `(storage language, generation)` the derivation read at, including
    /// a language that contributed no key.
    pub(crate) generations: Vec<(String, crate::analyzer::store::GenerationId)>,
    /// The candidate keys the store was asked about: the first `listed` were
    /// present, the rest were omitted.
    pub(crate) keys: Vec<brokk_bifrost_core::gitblob::BlobKey>,
    pub(crate) listed: usize,
}

impl ListingRetention {
    pub(crate) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::retention_budget::RetainedBytes;
        std::mem::size_of::<Self>()
            + self.keys.retained_bytes()
            + self.generations.capacity() * std::mem::size_of::<(String, i64)>()
            + self
                .generations
                .iter()
                .map(|(lang, _)| lang.capacity())
                .sum::<usize>()
    }
}

/// Retained include demand for the installed analyzer generation.
/// Missing or incomplete claimant evidence is never a negative proof.
pub struct InstalledClaimDemand<'a> {
    claimants: Vec<Option<InstalledClaimant<'a>>>,
}

struct InstalledClaimant<'a> {
    index: &'a dyn WorkspaceFactIndex,
    paths: std::sync::Arc<HashSet<Box<str>>>,
}

impl<'a> InstalledClaimDemand<'a> {
    pub fn new(analyzer: &'a dyn IAnalyzer) -> Self {
        let indexes = analyzer.workspace_fact_indexes();
        let claimants = crate::analyzer::languages::claim_inferring_languages()
            .iter()
            .filter(|language| analyzer.languages().contains(language))
            .map(|language| {
                indexes
                    .iter()
                    .copied()
                    .find(|index| index.fact_index_language() == *language)
                    .filter(|index| index.claim_derivation_complete())
                    .map(|index| InstalledClaimant {
                        index,
                        paths: index.demanded_claimable_paths(),
                    })
            })
            .collect();
        Self { claimants }
    }

    /// `None` is unknown. `Some(None)` proves no demand; otherwise the
    /// boolean says whether every demanding claimant retained this presence.
    pub fn candidate_matches(&self, rel: &str, present: bool) -> Option<Option<bool>> {
        let mut matches = None;
        for claimant in &self.claimants {
            let claimant = claimant.as_ref()?;
            if claimant.index.claim_demanded(rel) {
                let equal = claimant.paths.contains(rel) == present;
                matches = Some(matches.unwrap_or(true) && equal);
            }
        }
        Some(matches)
    }
}

pub trait WorkspaceFactIndex: Send + Sync {
    /// The language whose analyzed content this index describes.
    fn fact_index_language(&self) -> Language;

    /// This language's analyzed listing, derived once per request and carrying
    /// the basis a later request can reuse it on. `None` when the index keeps no
    /// such basis, which the caller treats as "never retained".
    fn analyzed_listing(&self) -> Option<AnalyzedListing> {
        None
    }

    /// The listing this request already holds, derived or seeded, without
    /// deriving one. Asking for it costs no store read.
    fn request_listing(&self) -> Option<AnalyzedListing> {
        None
    }

    /// The in-memory half of validating `retention`: the same live-path
    /// snapshot, input epoch, store handle and generations, and no unpersisted
    /// file state. The store half is the caller's batched fence.
    fn listing_basis_current(&self, _retention: &ListingRetention) -> bool {
        false
    }

    /// Give this request the listing a fence just validated, with the receipt
    /// of its derivation, so every later listing read in the request is a memo
    /// hit that replays that receipt.
    fn seed_analyzed_listing(
        &self,
        _files: &[ProjectFile],
        _retention: &std::sync::Arc<ListingRetention>,
        _receipt: &std::sync::Arc<crate::analyzer::common::QueryCacheBuildReceipt>,
    ) {
    }

    /// Whether this analyzer still holds a workspace listing proof, which a
    /// listing omission that may hide source would withdraw. An update with no
    /// changed file needs to run only while there is a proof to withdraw.
    fn holds_workspace_listing_proof(&self) -> bool {
        false
    }

    /// Whether the generation this analyzer was published from observed a
    /// listing omission that can hide a source. When the omission is gone the
    /// withdrawn proof can be rebuilt, so the update must run.
    fn hiding_omission_hidden(&self) -> bool {
        false
    }

    /// Whether a hiding omission also withdrew the selected inventory.
    fn selected_domain_hiding_omission_hidden(&self) -> bool {
        false
    }

    fn rust_named_declaration_placement_digest(&self, _name: &str) -> Option<StableDigest> {
        None
    }

    fn rust_member_ancestor_placement_digest(
        &self,
        _owner: &str,
        _identifier: Option<&str>,
    ) -> Option<StableDigest> {
        None
    }

    fn rust_declaration_placement_digest(&self, _file: &ProjectFile) -> Option<StableDigest> {
        None
    }

    /// Replay the shared declaration and structural-parent facts, before any
    /// language adapter adds its own parent interpretation.
    fn declaration_facts_digest(&self, declaration: &CodeUnit) -> StableDigest;

    /// Replay the shared signature projection before adapter-specific fallbacks.
    fn signature_metadata_digest(&self, declaration: &CodeUnit) -> StableDigest;

    /// Replay one complete name lookup, including an empty answer.
    fn definition_answer_digest(&self, name: &str) -> StableDigest;

    /// Look up an already normalized definition-tail key without normalizing it again.
    /// `None` means this delegate cannot certify the answer.
    fn normalized_tail_candidates(&self, _key: &str) -> Option<Vec<CodeUnit>> {
        None
    }

    /// Replay declarations addressed by a source identifier.
    fn identifier_candidate_answer_digest(&self, name: &str) -> StableDigest;

    /// Replay the complete short-name candidate set.
    fn short_name_candidate_answer_digest(&self, name: &str) -> StableDigest;

    /// Hydrate one path-backed module from this snapshot, including absence.
    /// An index without this authority cannot certify the question.
    fn path_synthetic_module_answer_digest(&self, _file: &ProjectFile) -> Option<StableDigest> {
        None
    }

    /// Complete eligible synthetic module set, before caller filtering.
    fn path_synthetic_modules_answer_digest(&self) -> Option<StableDigest> {
        None
    }

    /// A digest of everything this language's content identity folds except
    /// the analyzed file set: the language epoch, the analyzer configuration,
    /// the selected configuration and the package-identity inputs.
    ///
    /// Two snapshots whose file sets agree on every path and blob can still
    /// mean different things when this digest differs, because those inputs
    /// rekey declarations in files whose blobs did not change. `None` when the
    /// index cannot state it, which a caller treats as "moved".
    fn identity_inputs_digest(&self) -> Option<StableDigest> {
        None
    }

    /// Every analyzed path of this language with the blob it resolves to, or
    /// None when the listing could not be read completely (a store failure):
    /// a partial list would read the missing files as absent.
    fn analyzed_blobs(&self) -> Option<Vec<(ProjectFile, Oid)>>;

    /// [`Self::analyzed_blobs`] over the listing `listing` supplies, which runs
    /// under this index's own completeness scope. None when the listing is
    /// partial, or when a listed file's blob cannot be resolved: that language
    /// fails closed instead of reading the file as absent.
    fn blobs_of_listing(
        &self,
        _listing: &dyn Fn() -> Vec<ProjectFile>,
    ) -> Option<Vec<(ProjectFile, Oid)>> {
        self.analyzed_blobs()
    }

    fn projection_generations(
        &self,
    ) -> Option<&HashMap<String, brokk_bifrost_store_api::snapshot::GenerationId>> {
        None
    }

    fn projection_snapshots(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_store_api::snapshot::WorkspaceSnapshots>> {
        None
    }

    fn analyzed_blob_candidates_in(
        &self,
        _paths: &[ProjectFile],
        _read: &dyn UpdateProjectionReadApi,
    ) -> Option<Vec<AnalyzedBlobCandidate>> {
        None
    }

    fn blob_index_keys_in(
        &self,
        _file: &ProjectFile,
        _oid: Oid,
        _read: &dyn UpdateProjectionReadApi,
    ) -> Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>> {
        None
    }

    fn supports_analyzed_blob_projection(&self) -> bool {
        false
    }

    /// Prepare only the requested paths. None preserves a failed language,
    /// rather than interpreting a failed admission as an empty listing.
    fn analyzed_blob_candidates(
        &self,
        _paths: &[ProjectFile],
    ) -> Option<Vec<AnalyzedBlobCandidate>> {
        None
    }

    /// Resolve an admitted candidate under this endpoint's request selection.
    fn admitted_blob_oid(&self, _file: &ProjectFile) -> Option<Oid> {
        None
    }

    /// Whether this index reads package-identity inputs at all.
    fn has_workspace_package_identity_inputs(&self) -> bool {
        false
    }

    /// Whether `file`, which no analyzer parses, qualifies this language's
    /// declarations (`go.mod`, `Cargo.toml`). Answered from the path alone, so
    /// it also classifies a committed file the head no longer has.
    fn is_package_identity_input(&self, _path: &Path) -> bool {
        false
    }

    /// The package-identity inputs this language's head read, each with the
    /// blob of the bytes it read.
    ///
    /// These are not in [`Self::analyzed_blobs`], so a comparison of analyzed
    /// sources never sees them. `None` means the head cannot say what it read
    /// (the files moved since the generation was built, or a read failed),
    /// which is not an empty answer.
    fn package_identity_input_blobs(&self) -> Option<Vec<(ProjectFile, Oid)>> {
        Some(Vec::new())
    }

    /// Whether `file`, which this language reads as selected configuration but
    /// does not qualify its declarations with (`Cargo.lock`, `go.sum`,
    /// `package.json`), is such an input. Answered from the path alone, so it
    /// also classifies a committed file the head no longer has.
    fn is_selected_configuration_input(&self, _path: &Path) -> bool {
        false
    }

    /// The selected-configuration inputs this language's head was built
    /// against, each with the blob it read. A retained absence is not listed.
    /// Package-identity inputs are listed by
    /// [`Self::package_identity_input_blobs`] instead.
    ///
    /// `None` means the head cannot say what it read, which is not an empty
    /// answer.
    fn selected_configuration_input_blobs(&self) -> Option<Vec<(ProjectFile, Oid)>> {
        Some(Vec::new())
    }

    /// Every input this generation recorded, read from retained state and
    /// checked against nothing, so an engine-owned revision update can compare
    /// each one with the commit it claims (#15006). `None` means the generation
    /// cannot enumerate its inputs (a store failure, or a capturing language
    /// whose build recorded no configuration), which must never read as "no
    /// inputs".
    fn recorded_revision_inputs(&self) -> Option<RecordedRevisionInputs> {
        None
    }

    /// Re-list every input kind this language generation reads against
    /// `relisted` and verify exact equality with the generation's pinned
    /// `workspace_file_versions` rows, refused sources, signature inputs,
    /// configuration presence/absence, and package-identity digests (#15006).
    fn verify_closing_revision_inputs(
        &self,
        _relisted: &std::collections::BTreeSet<ProjectFile>,
    ) -> Result<(), String> {
        Err("cannot verify closing revision inputs".into())
    }

    /// Present configuration paths recorded by this generation, including
    /// package-identity inputs. Reads retained state only, without checking
    /// current disk contents, so a fence can recognize deleted directories.
    /// None means the generation could not capture its configuration inputs.
    fn retained_configuration_input_paths(&self) -> Option<Vec<ProjectFile>> {
        Some(Vec::new())
    }

    /// Every source-admission refusal persisted for the selected revision,
    /// with the blob identity recorded at admission time.
    fn refused_source_blobs(
        &self,
    ) -> Result<Vec<(ProjectFile, Oid)>, brokk_bifrost_store_api::error::StoreError>;

    /// Every `(family, key, digest)` the facts of `file`'s `blob` contribute to the
    /// name-keyed indexes a [`ReadKey::Index`] probes.
    ///
    /// `None` when this analyzer cannot enumerate them -- an incomplete file
    /// state, a store that cannot answer for the blob. That is not an empty
    /// answer: an empty answer would say "this blob touches no index key",
    /// which would let a changed blob pass verification.
    fn blob_index_keys(
        &self,
        file: &ProjectFile,
        blob: Oid,
    ) -> Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>;

    /// Test-only detail for a [`Self::blob_index_keys`] answer of `None`.
    ///
    /// The production answer is deliberately just `None`, because a warm base
    /// must fail closed when it cannot enumerate a blob's keys. A test that
    /// checks the enumerator succeeds needs the branch that refused, and the
    /// store error that refusal may have discarded.
    #[cfg(any(test, feature = "test-support"))]
    fn blob_index_keys_failure(&self, _file: &ProjectFile, _blob: Oid) -> Option<String> {
        None
    }

    /// Every `(family, key, digest)` the *persisted* facts of `blob` contribute, with
    /// `source` as that blob's own bytes.
    ///
    /// [`Self::blob_index_keys`] answers about a blob this analyzer has
    /// mounted; this answers about any blob the store holds facts for, which
    /// is what lets a run enumerate a committed revision's keys without
    /// building an analyzer over that revision. The keys are produced by the
    /// same code either way, so both spell a key the way the probe that reads
    /// it spells it.
    ///
    /// `None` when the store holds no complete facts for `blob` under this
    /// language, which is the honest answer that this blob's keys cannot be
    /// enumerated from here -- never an empty answer, which would claim the
    /// blob touches no index key at all.
    fn stored_blob_index_keys(
        &self,
        file: &ProjectFile,
        blob: Oid,
        source: &str,
    ) -> Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>;

    /// The workspace-relative paths this language's include-driven claim
    /// inference resolved against when it last derived the adopted set (every
    /// workspace file whose extension no language claims, #1837) that answer
    /// the include demand that derivation recorded: as it listed them, not as
    /// the workspace lists them now. Empty for a language that infers no
    /// claims.
    fn demanded_claimable_paths(&self) -> std::sync::Arc<HashSet<Box<str>>> {
        std::sync::Arc::default()
    }

    /// Whether this language's last claim derivation read every frontier
    /// file's imports. When it did not, its adopted set, demand and claimable
    /// paths may all be short, and nothing built on them is complete.
    fn claim_derivation_complete(&self) -> bool {
        true
    }

    /// The `.bifrostignore` rules digest this language's last claim
    /// derivation filtered its adoption with, or `None` for a language that
    /// infers no claims.
    fn claim_ignore_rules_digest(&self) -> Option<[u8; 32]> {
        None
    }

    /// Whether a file at `rel_path` could answer the include demand this
    /// language's last claim derivation recorded. False is the load-bearing
    /// answer: no include could reach such a file, so its presence cannot
    /// change what is adopted. A language that cannot say answers true.
    fn claim_demanded(&self, _rel_path: &str) -> bool {
        true
    }

    /// The file names that end some include demand key this language's last
    /// claim derivation recorded. A key is a path suffix, so a path whose file
    /// name is not listed cannot answer [`Self::claim_demanded`]; one lookup
    /// screens a listing before the per-suffix check. `None` screens nothing.
    fn claim_demand_file_names(&self) -> Option<HashSet<&str>> {
        None
    }

    /// Which of `files`' blobs the store holds this language's complete
    /// facts for at this analyzer's generation, in one set query.
    ///
    /// Facts are keyed by content, so a blob in the answer was adopted by some
    /// run in this generation, not necessarily at that path or by the base;
    /// a blob outside it was not published by any. Only a claim-inferring
    /// language is asked.
    fn stored_fact_blobs(
        &self,
        _files: &[(ProjectFile, Oid)],
    ) -> Result<HashSet<Oid>, brokk_bifrost_store_api::error::StoreError> {
        Err(brokk_bifrost_store_api::error::StoreError::new(format!(
            "{:?} publishes no stored-fact membership",
            self.fact_index_language()
        )))
    }

    /// Process-local identity of the fact store owning snapshot revisions.
    /// Clones share this identity; independent ephemeral stores do not.
    fn definition_inventory_owner(&self) -> Option<usize> {
        None
    }

    /// Exact selected snapshots covered by this delegate's listing proof.
    /// An empty or unknown proof cannot certify a definition inventory.
    fn definition_inventory_snapshots(
        &self,
    ) -> Option<brokk_bifrost_store_api::snapshot::ListedSnapshots> {
        None
    }

    /// Canonical per-file contributions to one definition bucket. Unknown
    /// inventory or incomplete per-file facts refuse the entire certificate.
    fn definition_inventory_entries(
        &self,
        _family: IndexFamily,
        _key: &[u8],
    ) -> Option<Vec<(String, String, StableDigest)>> {
        None
    }

    /// Query-local callable metrics from this language's structured AST.
    ///
    /// This is deliberately a fact-index seam rather than the authority-gated
    /// structural-search provider seam: metrics are source-local, but a stale
    /// selection must never be presented as exact. Implementations return
    /// `None` when the current snapshot cannot prove that its prepared facts
    /// are authoritative; callers then publish an explicit `unrecorded` row.
    fn callable_metrics_for_file(
        &self,
        _file: &ProjectFile,
    ) -> Option<
        Vec<(
            CodeUnit,
            brokk_bifrost_core::analyzer::cognitive_complexity::CallableMetrics,
        )>,
    > {
        None
    }
}

/// Snapshot identity captured before a solve. Kept separate from the inventory
/// digest so an unrelated revision can verify the same bucket at head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionInventorySnapshot {
    delegates: Vec<(
        Language,
        usize,
        brokk_bifrost_store_api::snapshot::ListedSnapshots,
    )>,
}

impl DefinitionInventorySnapshot {
    pub fn capture(analyzer: &dyn IAnalyzer) -> Option<Self> {
        let indexes = analyzer.workspace_fact_indexes();
        let mut delegates = Vec::new();
        for language in analyzer.languages() {
            let index = indexes
                .iter()
                .find(|index| index.fact_index_language() == language)?;
            let snapshots = index.definition_inventory_snapshots()?;
            if snapshots.snapshots().is_empty() {
                return None;
            }
            // Snapshot revision numbers are local to a store; distinct ephemeral
            // analyzers can reuse them. Bind the solve capability to its owner
            // as well as the selected workspace/generation/revision tuple.
            let owner = index.definition_inventory_owner()?;
            delegates.push((language, owner, snapshots));
        }
        if delegates.is_empty() {
            return None;
        }
        Some(Self { delegates })
    }

    pub fn languages(&self) -> Vec<Language> {
        self.delegates
            .iter()
            .map(|(language, _, _)| *language)
            .collect()
    }

    /// Recheck both before and after enumeration. No result may be attached to
    /// a solve if its exact selected workspace/generation/revision moved.
    pub fn digest(
        &self,
        analyzer: &dyn IAnalyzer,
        family: IndexFamily,
        key: &[u8],
    ) -> Option<StableDigest> {
        if Self::capture(analyzer).as_ref() != Some(self) {
            return None;
        }
        let normalization = match family {
            IndexFamily::DefinitionNormalizedTail => Some(DEFINITION_NORMALIZED_TAIL_VERSION),
            IndexFamily::DefinitionExact | IndexFamily::DefinitionIdentifier => None,
            _ => return None,
        };
        let mut hash = CanonicalHasher::new(b"bifrost:definition-index-inventory:v1");
        hash.field("family", family.stable_label().as_bytes());
        hash.field("key", key);
        hash.field(
            "normalization",
            &normalization
                .map(u32::to_le_bytes)
                .map(Vec::from)
                .unwrap_or_default(),
        );
        let languages = self.languages();
        hash.sequence("delegates", &languages, |hash, language| {
            hash.value(language.config_label().as_bytes());
        });
        let indexes = analyzer.workspace_fact_indexes();
        let mut entries = Vec::new();
        for language in languages {
            let index = indexes
                .iter()
                .find(|index| index.fact_index_language() == language)?;
            entries.extend(index.definition_inventory_entries(family, key)?);
            if entries.len() > 65_536 {
                return None;
            }
        }
        entries.sort_unstable();
        entries.dedup();
        hash.sequence("entries", &entries, |hash, (path, language, digest)| {
            hash.value(path.as_bytes());
            hash.value(language.as_bytes());
            hash.value(digest.as_bytes());
        });
        if Self::capture(analyzer).as_ref() != Some(self) {
            return None;
        }
        Some(StableDigest::from_array(hash.finish()))
    }
}

/// What moved between two workspaces, in the vocabulary a read key names.
///
/// Two sets, both computed once per head evaluation and then asked many
/// questions:
///
/// * the workspace-relative paths whose blob differs, was added, or was
///   removed, per language; and
/// * the `(family, key)` pairs whose per-file published row digests differ,
///   including keys present on only one side of a changed path.
///
/// The keys are produced by the store's own row builders, so a key here is
/// spelled the way the probe that reads it spells it. Nothing re-interprets a
/// qualified name, a short name, or an import segment.
///
/// [`Self::is_complete`] is the honest half. A blob whose facts could not be
/// enumerated, or a language with no fact index at all, leaves this set
/// smaller than the truth, and a smaller set would let a changed input pass
/// verification. A caller must widen rather than trust an incomplete answer.
#[derive(Debug)]
pub struct ChangedFacts {
    delta: ChangedDelta,
    /// The head's whole path map, retained because a `ReadKey::File` names the
    /// blob its reader saw, which need not be either side of this difference:
    /// a unit published by an earlier head run carries that run's blob. Only
    /// comparing against the head's own map answers exactly, and building it
    /// once here is what keeps verification linear in the number of units.
    head_blobs: HashMap<(Language, Box<str>), Oid>,
}

/// The head-independent half of [`ChangedFacts`]: what moved, without the
/// head's own path map.
///
/// A delta can be computed once, when a workspace advances from one snapshot
/// to the next, kept, [`Self::union`]ed with the deltas of later steps, and
/// attached to whichever head finally asks with [`ChangedFacts::at_head`]. The
/// union of the step deltas covers everything that moved between the first
/// snapshot and the last: a key whose published digest differs between the
/// two ends differs at some step. It can be larger than the direct
/// difference (a key that moved and moved back stays), and a larger set costs
/// only reuse.
///
/// [`Self::between`] is the guarded producer. Besides the file difference it
/// refuses to be [`Self::is_complete`] when an input that decides what a
/// snapshot means moved without a path moving: a package-identity input such as
/// `go.mod`, the selected configuration, the language epoch or the analyzer
/// configuration. Those rekey declarations in files whose blobs are unchanged,
/// so the path and key sets alone would understate what moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedDelta {
    paths: HashMap<Language, HashSet<Box<str>>>,
    keys: HashSet<(IndexFamily, Box<[u8]>)>,
    unenumerated: Vec<(Language, Box<str>)>,
    languages_without_index: Vec<Language>,
    /// The head's own record of what it read could not be retrieved: its
    /// source-admission refusals, or the identity inputs it read.
    refused_sources_incomplete: bool,
    /// Languages whose identity inputs other than the analyzed file set
    /// differ between the two ends, or cannot be compared.
    identity_inputs_moved: Vec<Language>,
    /// The `.bifrostignore` rules differ between the two ends, or one end's
    /// rules could not be read. A committed-tree comparison classifies the
    /// committed paths with the head's rules, which are the committed tree's
    /// only when the two rule sets are the same (#14737).
    ignore_rules_moved: bool,
    /// No base was compared, so no index difference is known at all.
    without_base: bool,
}

impl ChangedDelta {
    fn empty() -> Self {
        Self {
            paths: HashMap::default(),
            keys: HashSet::default(),
            unenumerated: Vec::new(),
            languages_without_index: Vec::new(),
            refused_sources_incomplete: false,
            identity_inputs_moved: Vec::new(),
            ignore_rules_moved: false,
            without_base: false,
        }
    }

    /// What moved from `old` to `new`, complete only when no identity input
    /// moved with it.
    ///
    /// This is the producer for a warm base, which compares two analyzers of
    /// the same workspace at different times. [`ChangedFacts::between`] (the
    /// diff_base path) does not apply the guard: there, an identity input
    /// that moves is a file difference that the units' own recorded reads and
    /// the committed-tree package-identity differences already account for
    /// key by key, and the guard would turn every manifest edit into a full run.
    pub fn between(old: &WorkspaceAnalyzer, new: &WorkspaceAnalyzer) -> Self {
        let mut delta = compare_workspaces(old, new).0;
        delta.identity_inputs_moved = identity_inputs_moved(old, new);
        delta
    }

    /// Everything that moved in `self` or in `later`, for a chain of steps.
    pub fn union(mut self, later: &Self) -> Self {
        for (language, paths) in &later.paths {
            self.paths
                .entry(*language)
                .or_default()
                .extend(paths.iter().cloned());
        }
        self.keys.extend(later.keys.iter().cloned());
        self.unenumerated.extend(later.unenumerated.iter().cloned());
        self.languages_without_index
            .extend(later.languages_without_index.iter().copied());
        self.identity_inputs_moved
            .extend(later.identity_inputs_moved.iter().copied());
        self.refused_sources_incomplete |= later.refused_sources_incomplete;
        self.ignore_rules_moved |= later.ignore_rules_moved;
        self.without_base |= later.without_base;
        self.unenumerated.sort();
        self.unenumerated.dedup();
        self.languages_without_index.sort();
        self.languages_without_index.dedup();
        self.identity_inputs_moved.sort();
        self.identity_inputs_moved.dedup();
        self
    }

    /// Whether every changed blob's facts were enumerated, every language the
    /// two analyzers serve published a fact index, and no identity input or
    /// ignore rule moved.
    pub fn is_complete(&self) -> bool {
        self.unenumerated.is_empty()
            && self.languages_without_index.is_empty()
            && self.identity_inputs_moved.is_empty()
            && !self.ignore_rules_moved
            && !self.refused_sources_incomplete
            && !self.without_base
    }

    /// The languages whose identity inputs moved without a file difference
    /// accounting for it. See [`Self::between`].
    pub fn identity_inputs_moved(&self) -> &[Language] {
        &self.identity_inputs_moved
    }

    /// Whether a changed file has different published entries under this key.
    pub fn contains(&self, family: IndexFamily, key: &[u8]) -> bool {
        self.keys.contains(&(family, Box::from(key)))
    }

    /// Whether this path's blob differs between the two workspaces.
    pub fn path_changed(&self, language: Language, rel_path: &str) -> bool {
        self.paths
            .get(&language)
            .is_some_and(|paths| paths.contains(rel_path))
    }

    /// Every workspace-relative path whose blob differs, with its language.
    /// Carries files only: the difference holds no line ranges.
    pub fn changed_paths(&self) -> impl Iterator<Item = (Language, &str)> + '_ {
        self.paths
            .iter()
            .flat_map(|(language, paths)| paths.iter().map(move |path| (*language, path.as_ref())))
    }

    /// How many paths changed, over every language.
    pub fn changed_path_count(&self) -> usize {
        self.paths.values().map(HashSet::len).sum()
    }

    // Outer None is an absent file; inner None is a side whose facts
    // cannot be enumerated. Only two complete sides can prove equality.
    #[allow(clippy::type_complexity)]
    fn record_index_difference(
        &mut self,
        language: Language,
        rel_path: &str,
        base: Option<Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>>,
        head: Option<Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>>,
    ) {
        self.paths
            .entry(language)
            .or_default()
            .insert(Box::from(rel_path));
        self.record_key_difference(language, rel_path, base, head);
    }

    /// The key half of [`Self::record_index_difference`], for a path whose
    /// facts may differ although the path itself is not a change: an unclaimed
    /// file both sides hold that only the base may have adopted.
    #[allow(clippy::type_complexity)]
    fn record_key_difference(
        &mut self,
        language: Language,
        rel_path: &str,
        base: Option<Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>>,
        head: Option<Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>>,
    ) {
        if matches!(base, Some(None)) || matches!(head, Some(None)) {
            self.unenumerated.push((language, Box::from(rel_path)));
        }
        let to_map = |entries: Option<Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>>>| {
            entries
                .flatten()
                .unwrap_or_default()
                .into_iter()
                .map(|(family, key, digest)| ((family, key), digest))
                .collect::<HashMap<_, _>>()
        };
        let base = to_map(base);
        let head = to_map(head);
        for (key, digest) in &base {
            if head.get(key) != Some(digest) {
                self.keys.insert(key.clone());
            }
        }
        for (key, digest) in &head {
            if base.get(key) != Some(digest) {
                self.keys.insert(key.clone());
            }
        }
    }

    /// Compare retained inputs by blob in both directions, with one pass over
    /// the committed tree shared by all languages and input kinds.
    fn record_input_differences(
        &mut self,
        indexes: &HashMap<Language, &dyn WorkspaceFactIndex>,
        analyzed: &HashMap<Language, HashMap<Box<str>, (ProjectFile, Oid)>>,
        project: &dyn crate::Project,
        base_blobs: &[(Box<str>, Oid)],
        base_blob_by_path: &HashMap<Box<str>, Oid>,
    ) {
        enum InputKind {
            PackageIdentity,
            SelectedConfiguration,
        }
        let mut participating = Vec::new();
        for (&language, &index) in indexes {
            let mut kinds = vec![(
                InputKind::SelectedConfiguration,
                index.selected_configuration_input_blobs(),
            )];
            if index.has_workspace_package_identity_inputs() {
                kinds.push((
                    InputKind::PackageIdentity,
                    index.package_identity_input_blobs(),
                ));
            }
            for (kind, inputs) in kinds {
                let Some(inputs) = inputs else {
                    self.refused_sources_incomplete = true;
                    continue;
                };
                let inputs = inputs
                    .into_iter()
                    .map(|(file, blob)| {
                        (
                            Box::<str>::from(crate::path_utils::rel_path_string(&file).as_str()),
                            blob,
                        )
                    })
                    .collect::<HashMap<_, _>>();
                participating.push((language, index, kind, inputs));
            }
        }
        let mut record = |language, kind: &InputKind, path: &str| {
            self.paths
                .entry(language)
                .or_default()
                .insert(Box::from(path));
            // The normal source comparison above enumerates a path's changed
            // keys only for the language that analyzes it, so a configuration
            // input is enumerated only when its own language analyzes the path
            // (a build.gradle.kts that Kotlin analyzes says nothing about the
            // dependency evidence Java reads from it). Package identity can
            // also rekey declarations in unchanged files.
            if matches!(kind, InputKind::PackageIdentity)
                || !analyzed
                    .get(&language)
                    .is_some_and(|blobs| blobs.contains_key(path))
            {
                self.unenumerated.push((language, Box::from(path)));
            }
        };
        for (language, _, kind, inputs) in &participating {
            for (path, blob) in inputs {
                if base_blob_by_path.get(path) != Some(blob) {
                    record(*language, kind, path);
                }
            }
        }
        // A committed input the head did not read is a difference. Package
        // identity has no exemption: the head reads those inputs from the
        // whole listing, and Go naming reads manifests from disk directly. A
        // selected-configuration input exists only if the head's listing
        // selects it, so a committed file that is still on disk but outside
        // the listing (`is_gitignored`) was never an input on either side.
        for (rel_path, _) in base_blobs {
            let path = Path::new(rel_path.as_ref());
            let mut outside_listing = None;
            for (language, index, kind, inputs) in &participating {
                let is_input = match kind {
                    InputKind::PackageIdentity => index.is_package_identity_input(path),
                    InputKind::SelectedConfiguration => {
                        index.is_selected_configuration_input(path)
                            && !*outside_listing.get_or_insert_with(|| project.is_gitignored(path))
                    }
                };
                if !inputs.contains_key(rel_path) && is_input {
                    record(*language, kind, rel_path);
                }
            }
        }
        self.unenumerated.sort();
        self.unenumerated.dedup();
    }

    fn record_changed_blob(
        &mut self,
        language: Language,
        rel_path: &str,
        file: &ProjectFile,
        blob: Oid,
        index: Option<&dyn WorkspaceFactIndex>,
    ) {
        self.paths
            .entry(language)
            .or_default()
            .insert(Box::from(rel_path));
        match index.and_then(|index| index.blob_index_keys(file, blob)) {
            Some(keys) => self
                .keys
                .extend(keys.into_iter().map(|(family, key, _)| (family, key))),
            None => self.unenumerated.push((language, Box::from(rel_path))),
        }
    }
}

/// The file and key difference between two workspaces, with the head's own
/// path map, which the same pass already enumerated. Both
/// [`ChangedFacts::between`] and [`ChangedDelta::between`] start from this.
fn compare_workspaces(
    base: &WorkspaceAnalyzer,
    head: &WorkspaceAnalyzer,
) -> (ChangedDelta, HashMap<(Language, Box<str>), Oid>) {
    let mut delta = ChangedDelta::empty();
    delta.refused_sources_incomplete = base.analyzer().has_selected_path_evidence_denials()
        || head.analyzer().has_selected_path_evidence_denials();
    let mut head_path_blobs = HashMap::default();
    let base_indexes = fact_indexes_by_language(base);
    let head_indexes = fact_indexes_by_language(head);
    for (analyzer, indexes) in [(base, &base_indexes), (head, &head_indexes)] {
        for language in analyzer.analyzer().languages() {
            if !indexes.contains_key(&language) {
                delta.languages_without_index.push(language);
            }
        }
    }
    delta.languages_without_index.sort();
    delta.languages_without_index.dedup();

    let mut languages = base_indexes.keys().copied().collect::<Vec<_>>();
    languages.extend(head_indexes.keys().copied());
    languages.sort();
    languages.dedup();
    for language in languages {
        // A side with no index for the language lists nothing; a side whose
        // listing failed cannot show which of its files are absent.
        let listed = |analyzer: &WorkspaceAnalyzer,
                      indexes: &HashMap<Language, &dyn WorkspaceFactIndex>| {
            match indexes.get(&language) {
                Some(index) => blob_map(analyzer, *index),
                None => Some(HashMap::default()),
            }
        };
        let (Some(base_blobs), Some(head_blobs)) =
            (listed(base, &base_indexes), listed(head, &head_indexes))
        else {
            delta.languages_without_index.push(language);
            continue;
        };
        let mut paths = base_blobs
            .keys()
            .chain(head_blobs.keys())
            .collect::<Vec<_>>();
        paths.sort();
        paths.dedup();
        for rel_path in paths {
            let base_blob = base_blobs.get(rel_path);
            let head_blob = head_blobs.get(rel_path);
            if base_blob.map(|(_, blob)| blob) == head_blob.map(|(_, blob)| blob) {
                continue;
            }
            let entries = |side: Option<&(ProjectFile, Oid)>,
                           index: Option<&&dyn WorkspaceFactIndex>| {
                side.map(|(file, blob)| index.and_then(|index| index.blob_index_keys(file, *blob)))
            };
            delta.record_index_difference(
                language,
                rel_path,
                entries(base_blob, base_indexes.get(&language)),
                entries(head_blob, head_indexes.get(&language)),
            );
        }
        for (rel_path, (_, blob)) in &head_blobs {
            head_path_blobs.insert((language, rel_path.clone()), *blob);
        }
    }
    delta.languages_without_index.sort();
    delta.languages_without_index.dedup();
    (delta, head_path_blobs)
}

/// The identity guard of [`ChangedDelta::between`]: per language, everything
/// the content identity folds except the file set. A language present on one
/// side only, or one whose digest cannot be stated, counts as moved.
fn identity_inputs_moved(base: &WorkspaceAnalyzer, head: &WorkspaceAnalyzer) -> Vec<Language> {
    let base_indexes = fact_indexes_by_language(base);
    let head_indexes = fact_indexes_by_language(head);
    let mut languages = base_indexes.keys().copied().collect::<Vec<_>>();
    languages.extend(head_indexes.keys().copied());
    languages.sort();
    languages.dedup();
    languages.retain(|language| {
        let digest = |indexes: &HashMap<Language, &dyn WorkspaceFactIndex>| {
            indexes
                .get(language)
                .and_then(|index| index.identity_inputs_digest())
        };
        let (base_digest, head_digest) = (digest(&base_indexes), digest(&head_indexes));
        base_digest.is_none() || base_digest != head_digest
    });
    languages
}

impl ChangedFacts {
    /// Project a transaction-certified path set and admit exactly the head
    /// File keys that the caller collected from its replay ledgers.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn between_projection(
        base: &WorkspaceAnalyzer,
        head: &WorkspaceAnalyzer,
        paths: &HashMap<Language, Vec<ProjectFile>>,
        consulted: &HashMap<Language, Vec<ProjectFile>>,
    ) -> Self {
        let Some(store) = base.store() else {
            return Self::between(base, head);
        };
        let read = match store.begin_update_projection_read_handle() {
            Ok(read) => read,
            Err(error) => {
                base.analyzer().record_query_failure(error);
                return Self::between(base, head);
            }
        };
        Self::between_projection_in(base, head, paths, consulted, read.as_ref())
    }

    fn between_projection_in(
        base: &WorkspaceAnalyzer,
        head: &WorkspaceAnalyzer,
        paths: &HashMap<Language, Vec<ProjectFile>>,
        consulted: &HashMap<Language, Vec<ProjectFile>>,
        read: &dyn UpdateProjectionReadApi,
    ) -> Self {
        // Keep each endpoint's legacy query cache alive across admission and
        // index reads. In particular, selected variants seeded by the frozen
        // reader must not be discarded and re-read on another connection.
        let _base_scope = AnalyzerQueryScope::capturing_read_incompleteness(base.analyzer());
        let _head_scope = AnalyzerQueryScope::capturing_read_incompleteness(head.analyzer());
        let base_indexes = fact_indexes_by_language(base);
        let head_indexes = fact_indexes_by_language(head);
        let mut base_blobs = admitted_blob_projection(base, paths, read);
        let mut head_blobs = admitted_blob_projection(head, paths, read);
        let mut delta = ChangedDelta::empty();
        delta.refused_sources_incomplete = base.analyzer().has_selected_path_evidence_denials()
            || head.analyzer().has_selected_path_evidence_denials();
        let mut unavailable_listings = HashSet::default();
        for (workspace, indexes) in [(base, &base_indexes), (head, &head_indexes)] {
            for language in workspace.analyzer().languages() {
                if !indexes.contains_key(&language) {
                    delta.languages_without_index.push(language);
                }
            }
        }
        for (language, paths) in paths {
            let old = if base_indexes.contains_key(language) {
                base_blobs.remove(language).flatten()
            } else {
                Some(HashMap::default())
            };
            let new = if head_indexes.contains_key(language) {
                head_blobs.remove(language).flatten()
            } else {
                Some(HashMap::default())
            };
            let (Some(old), Some(new)) = (old, new) else {
                delta.languages_without_index.push(*language);
                unavailable_listings.insert(*language);
                continue;
            };
            let mut names = paths
                .iter()
                .map(crate::path_utils::rel_path_string)
                .collect::<Vec<_>>();
            names.sort();
            names.dedup();
            for path in names {
                let old_blob = old.get(path.as_str());
                let new_blob = new.get(path.as_str());
                // Preserve the full comparison's equal-OID skip, even when
                // the selected variant changed.
                if old_blob.map(|(_, oid)| oid) == new_blob.map(|(_, oid)| oid) {
                    continue;
                }
                let entries =
                    |blob: Option<&(ProjectFile, Oid)>, index: Option<&&dyn WorkspaceFactIndex>| {
                        blob.map(|(file, oid)| {
                            index.and_then(|index| index.blob_index_keys_in(file, *oid, read))
                        })
                    };
                let old_entries = {
                    let _scope = AnalyzerQueryScope::capturing_read_incompleteness(base.analyzer());
                    entries(old_blob, base_indexes.get(language))
                };
                let new_entries = {
                    let _scope = AnalyzerQueryScope::capturing_read_incompleteness(head.analyzer());
                    entries(new_blob, head_indexes.get(language))
                };
                delta.record_index_difference(*language, path.as_str(), old_entries, new_entries);
            }
        }
        let mut head_path_blobs = HashMap::default();
        for (language, paths) in consulted {
            crate::profiling::note_with(|| {
                format!("update_delta.consulted[{language:?}] keys={}", paths.len())
            });
            #[cfg(any(test, feature = "test-support"))]
            update_delta_event(UpdateDeltaEvent::Consulted {
                language: *language,
                keys: paths.len(),
            });
        }
        for (language, blobs) in admitted_blob_projection(head, consulted, read) {
            let Some(blobs) = blobs else {
                delta.languages_without_index.push(language);
                continue;
            };
            if !unavailable_listings.contains(&language) {
                head_path_blobs.extend(
                    blobs
                        .into_iter()
                        .map(|(path, (_, oid))| ((language, path), oid)),
                );
            }
        }
        delta.languages_without_index.sort();
        delta.languages_without_index.dedup();
        Self {
            delta,
            head_blobs: head_path_blobs,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn assert_projection_equivalent(
        &self,
        reference: &Self,
        consulted: &HashMap<Language, Vec<ProjectFile>>,
    ) {
        let canonical = |delta: &ChangedDelta| {
            let mut delta = delta.clone();
            delta.unenumerated.sort();
            delta.languages_without_index.sort();
            delta.identity_inputs_moved.sort();
            delta
        };
        assert_eq!(canonical(&self.delta), canonical(&reference.delta));
        for (language, paths) in consulted {
            for file in paths {
                let path = crate::path_utils::rel_path_string(file);
                assert_eq!(
                    self.head_blob(*language, path.as_str()),
                    reference.head_blob(*language, path.as_str()),
                    "head File answer for {language:?} {path}"
                );
            }
        }
    }

    /// The difference between two workspaces for a diff_base run. Unlike
    /// [`ChangedDelta::between`] it applies no identity guard; see there.
    pub fn between(base: &WorkspaceAnalyzer, head: &WorkspaceAnalyzer) -> Self {
        let (delta, head_blobs) = compare_workspaces(base, head);
        Self { delta, head_blobs }
    }

    /// A delta computed earlier, attached to the head it leads to.
    ///
    /// The caller states that `delta` covers everything that moved from the
    /// snapshot it is compared against to `head`; this only reads the head's
    /// own path map, which a `ReadKey::File` is checked against.
    pub fn at_head(mut delta: ChangedDelta, head: &WorkspaceAnalyzer) -> Self {
        delta.refused_sources_incomplete |= head.analyzer().has_selected_path_evidence_denials();
        let mut head_blobs = HashMap::default();
        let head_indexes = fact_indexes_by_language(head);
        for (language, index) in head_indexes {
            let Some(blobs) = blob_map(head, index) else {
                delta.languages_without_index.push(language);
                continue;
            };
            for (rel_path, (_, blob)) in blobs {
                head_blobs.insert((language, rel_path), blob);
            }
        }
        delta.languages_without_index.sort();
        delta.languages_without_index.dedup();
        Self { delta, head_blobs }
    }

    /// The difference between a committed base subtree and `head`, with the
    /// base's facts read from the store instead of from a base analyzer.
    ///
    /// This is [`Self::between`] for a run that is not going to build the base
    /// at all. The base side is `base_blobs`, the `(workspace-relative path,
    /// blob)` listing of one committed tree, and the base blobs' index keys
    /// come from the facts the store already holds for them -- published by
    /// the run that evaluated that base, keyed by content, and therefore still
    /// the base's own facts. `base_source` supplies the bytes of the few blobs
    /// that moved, which hydration needs and which the object database can
    /// answer without materializing a tree.
    ///
    /// A base path is considered when the head serves its language and does
    /// not ignore it. A path whose keys cannot be enumerated leaves this set
    /// incomplete when the head analyzes that path too -- both sides published
    /// facts for it, so a failure there is missing evidence -- and is skipped
    /// when the head does not, because a blob no analyzer ever parsed
    /// published no index key to miss. (Reclamation cannot make that second
    /// case wrong: rows are reclaimed when a generation moves, and a
    /// generation move rotates the analysis epoch that every reusable unit's
    /// key carries.) A base path whose extension no language claims has no
    /// language in the listing; [`Self::record_unclaimed_base_paths`] decides
    /// it from the adopting language's own evidence.
    ///
    /// The difference also covers the non-source inputs the head read: the
    /// package-identity inputs (`go.mod`, `Cargo.toml`) and the selected
    /// configuration (`Cargo.lock`, `go.sum`, `package.json`). They are
    /// compared by blob, because an uncommitted edit to one changes what the
    /// head means without changing any analyzed blob (see
    /// [`ChangedDelta::record_input_differences`]).
    pub fn from_committed_tree(
        head: &WorkspaceAnalyzer,
        base_blobs: &[(Box<str>, Oid)],
        base_source: &dyn Fn(Oid) -> Option<String>,
    ) -> Self {
        let mut facts = Self {
            delta: ChangedDelta::empty(),
            head_blobs: HashMap::default(),
        };
        facts.delta.refused_sources_incomplete |=
            head.analyzer().has_selected_path_evidence_denials();
        let head_indexes = fact_indexes_by_language(head);
        for language in head.analyzer().languages() {
            if !head_indexes.contains_key(&language) {
                facts.delta.languages_without_index.push(language);
            }
        }
        let mut head_by_language: HashMap<Language, HashMap<Box<str>, (ProjectFile, Oid)>> =
            HashMap::default();
        let mut refused_by_language: HashMap<Language, HashMap<Box<str>, Oid>> = HashMap::default();
        for (language, index) in &head_indexes {
            let Some(blobs) = blob_map(head, *index) else {
                facts.delta.languages_without_index.push(*language);
                continue;
            };
            for (rel_path, (_, blob)) in &blobs {
                facts
                    .head_blobs
                    .insert((*language, rel_path.clone()), *blob);
            }
            head_by_language.insert(*language, blobs);
            match index.refused_source_blobs() {
                Ok(refusals) => {
                    refused_by_language.insert(
                        *language,
                        refusals
                            .into_iter()
                            .map(|(file, blob)| {
                                (
                                    Box::from(crate::path_utils::rel_path_string(&file).as_str()),
                                    blob,
                                )
                            })
                            .collect(),
                    );
                }
                Err(error) => {
                    head.analyzer().record_query_failure(error);
                    facts.delta.refused_sources_incomplete = true;
                }
            }
        }

        let project = head.analyzer().project();
        let root = project.root().to_path_buf();
        // One pass over the committed listing, so the head pass below is a
        // lookup per head file rather than a scan of the whole tree.
        let base_blob_by_path = base_blobs
            .iter()
            .map(|(rel_path, blob)| (rel_path.clone(), *blob))
            .collect::<HashMap<Box<str>, Oid>>();
        let committed_rules =
            committed_ignore_rules_match(head, &root, base_blobs, &base_blob_by_path, base_source);
        facts.delta.ignore_rules_moved = committed_rules.is_none();
        let committed_ignores = |rel_path: &str| {
            committed_rules
                .as_ref()
                .is_some_and(|rules| rules.is_ignored_path(Path::new(rel_path)))
        };
        let mut base_by_language: HashMap<Language, HashSet<Box<str>>> = HashMap::default();
        // Committed paths whose extension no language claims, which only an
        // include-driven adoption makes analyzed (#1837); collected only for a
        // head that indexes a language adopting them.
        let infers_claims = crate::analyzer::languages::claim_inferring_languages()
            .iter()
            .any(|language| head_indexes.contains_key(language));
        let mut unclaimed = Vec::new();
        for (rel_path, blob) in base_blobs {
            let file = ProjectFile::new(root.clone(), Path::new(rel_path.as_ref()).to_path_buf());
            let language = file.language();
            // An ignored unclaimed path is still an include candidate: claim
            // resolution reads every claimable file and filters ignored ones
            // only from what it adopts.
            if language == Language::None {
                if infers_claims && file.has_unclaimed_extension() {
                    unclaimed.push((rel_path.as_ref(), *blob, file));
                }
                continue;
            }
            // The committed tree analyzes what its own rules admit. A head
            // whose project applies other rules (a scoped file set bypasses
            // them) is compared against that, not against itself.
            let ignored = match &committed_rules {
                Some(rules) => rules.is_ignored_path(Path::new(rel_path.as_ref())),
                None => match project.is_bifrostignored(Path::new(rel_path.as_ref())) {
                    Ok(ignored) => ignored,
                    Err(error) => {
                        head.analyzer()
                            .record_query_failure(std::io::Error::other(error).into());
                        facts.delta.refused_sources_incomplete = true;
                        continue;
                    }
                },
            };
            if ignored {
                continue;
            }
            let Some(index) = head_indexes.get(&language) else {
                facts.delta.languages_without_index.push(language);
                continue;
            };
            base_by_language
                .entry(language)
                .or_default()
                .insert(rel_path.clone());
            let head_blob = head_by_language
                .get(&language)
                .and_then(|blobs| blobs.get(rel_path))
                .map(|(_, blob)| *blob)
                .or_else(|| {
                    refused_by_language
                        .get(&language)
                        .and_then(|blobs| blobs.get(rel_path).copied())
                });
            if head_blob == Some(*blob) {
                continue;
            }
            facts
                .delta
                .paths
                .entry(language)
                .or_default()
                .insert(rel_path.clone());
            let head_entries = head_by_language
                .get(&language)
                .and_then(|blobs| blobs.get(rel_path))
                .map(|(head_file, head_blob)| index.blob_index_keys(head_file, *head_blob));
            // A configured parse variant is the head's selection for a path the
            // head holds. A path the head lacks (deleted, or outside a
            // `--sources` file set) has no head variant to key the base blob
            // with, so its base facts cannot be enumerated from the head (#12508).
            if head_blob.is_none() && language.uses_configured_parse_variants() {
                facts
                    .delta
                    .record_index_difference(language, rel_path, Some(None), head_entries);
                continue;
            }
            let keys = base_source(*blob)
                .and_then(|source| index.stored_blob_index_keys(&file, *blob, &source));
            // An absent deleted blob never published facts in this generation;
            // retain the existing reclamation/admission exception.
            let base_entries = if keys.is_none() && head_blob.is_none() {
                None
            } else {
                Some(keys)
            };
            facts
                .delta
                .record_index_difference(language, rel_path, base_entries, head_entries);
        }

        facts.record_unclaimed_base_paths(
            &unclaimed,
            &head_indexes,
            &head_by_language,
            &refused_by_language,
            &mut base_by_language,
            &base_blob_by_path,
            &committed_ignores,
            head,
            base_source,
        );

        for (language, blobs) in &head_by_language {
            let base_paths = base_by_language.get(language);
            for (rel_path, (file, blob)) in blobs {
                let unchanged = base_blob_by_path.get(rel_path).copied() == Some(*blob)
                    && base_paths.is_some_and(|paths| paths.contains(rel_path));
                if unchanged {
                    continue;
                }
                if base_paths.is_some_and(|paths| paths.contains(rel_path)) {
                    continue;
                }
                facts.delta.record_changed_blob(
                    *language,
                    rel_path,
                    file,
                    *blob,
                    head_indexes.get(language).copied(),
                );
            }
        }
        facts.delta.record_input_differences(
            &head_indexes,
            &head_by_language,
            project,
            base_blobs,
            &base_blob_by_path,
        );
        for (language, refusals) in &refused_by_language {
            let base_paths = base_by_language.get(language);
            for (rel_path, blob) in refusals {
                let unchanged = base_blob_by_path.get(rel_path).copied() == Some(*blob)
                    && base_paths.is_some_and(|paths| paths.contains(rel_path));
                if !unchanged {
                    facts
                        .delta
                        .paths
                        .entry(*language)
                        .or_default()
                        .insert(rel_path.clone());
                }
            }
        }
        facts.delta.languages_without_index.sort();
        facts.delta.languages_without_index.dedup();
        facts
    }

    /// Classify the committed paths no extension claims, for each language
    /// that adopts such files by resolving its own sources' includes (#1837).
    ///
    /// The listing says nothing about whether the base adopted one (#14737),
    /// and the head's adoption is no evidence of the base's: a fragment the
    /// head first includes has the same blob on both sides. So the evidence
    /// here only ever adds a change, and never cancels one.
    ///
    /// * A path the head holds with the committed blob contributes the head's
    ///   keys as additions, because the base may not have adopted it, but is
    ///   not a changed path: with every other path equal the committed tree
    ///   adopts it too (below), and any other difference is a changed path of
    ///   its own.
    /// * Otherwise, a blob the store holds the language's facts for may have
    ///   been adopted by the base, so its keys are enumerated as removed.
    ///   Facts are keyed by content, so the base need not be the run that
    ///   published them (an empty `.gitkeep` shares its blob with any empty
    ///   header); a spurious removal costs only reuse. For the same reason
    ///   the stored keys never cancel the head's: a path the head holds with
    ///   another blob contributes its stored keys and the head's keys both.
    /// * A blob without stored facts was published by no run in this
    ///   generation, so the base did not adopt it -- the same premise a
    ///   deleted blob's keys rest on.
    ///
    /// Which paths are changed, rather than only contributing keys, is what a
    /// HEAD publication needs. With every other path equal, adoption is a
    /// pure function of the analyzed sources and the claimable set, and a
    /// claimable path that answers none of the head's recorded include demand
    /// can neither be adopted nor change a resolution. So the committed tree
    /// can adopt what the head did not only when the two claimable sets
    /// differ in a demanded path, in either direction:
    ///
    /// * a committed path the head holds with another blob, or a demanded
    ///   committed path the head did not have when it derived its adoption
    ///   (deleted), is a changed path;
    /// * a demanded claimable head path the committed tree does not list, and
    ///   that the head does not analyze, is a changed path: include
    ///   resolution falls back to a unique candidate, so an extra untracked
    ///   candidate can stop the head from adopting a committed fragment.
    ///
    /// A path the head still has and could claim is not a change by itself;
    /// a file read of a path the head does not analyze already fails on the
    /// head's own path map.
    #[allow(clippy::too_many_arguments)]
    fn record_unclaimed_base_paths(
        &mut self,
        unclaimed: &[(&str, Oid, ProjectFile)],
        head_indexes: &HashMap<Language, &dyn WorkspaceFactIndex>,
        head_by_language: &HashMap<Language, HashMap<Box<str>, (ProjectFile, Oid)>>,
        refused_by_language: &HashMap<Language, HashMap<Box<str>, Oid>>,
        base_by_language: &mut HashMap<Language, HashSet<Box<str>>>,
        base_blob_by_path: &HashMap<Box<str>, Oid>,
        committed_ignores: &dyn Fn(&str) -> bool,
        head: &WorkspaceAnalyzer,
        base_source: &dyn Fn(Oid) -> Option<String>,
    ) {
        // Moved rules already make the delta incomplete, and an incomplete
        // delta is discarded by every caller, so no fragment's keys or stored
        // facts could serve a reuse: none are read.
        if self.delta.ignore_rules_moved {
            return;
        }
        for language in crate::analyzer::languages::claim_inferring_languages() {
            let Some(index) = head_indexes.get(language) else {
                continue;
            };
            let analyzed = head_by_language.get(language);
            let head_blob = |rel_path: &str| {
                analyzed
                    .and_then(|blobs| blobs.get(rel_path))
                    .map(|(_, blob)| *blob)
                    .or_else(|| {
                        refused_by_language
                            .get(language)
                            .and_then(|blobs| blobs.get(rel_path).copied())
                    })
            };
            if !index.claim_derivation_complete() {
                self.delta.refused_sources_incomplete = true;
                continue;
            }
            let demanded_claimable = index.demanded_claimable_paths();
            let demand_names = index.claim_demand_file_names();
            let claim_demanded = |rel_path: &str| {
                demand_names.as_ref().is_none_or(|names| {
                    std::path::Path::new(rel_path)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| names.contains(name))
                }) && index.claim_demanded(rel_path)
            };
            // Adoption is a pure function of the analyzed sources and the
            // demanded claimable set. When neither moved, the committed tree
            // adopts exactly what the head does, so no stored evidence is
            // needed: a fragment the head holds with the committed blob is
            // unchanged, and nothing else of it is adopted on either side.
            if !self.adoption_inputs_moved(
                *language,
                unclaimed,
                analyzed,
                refused_by_language.get(language),
                &demanded_claimable,
                &claim_demanded,
                base_blob_by_path,
                committed_ignores,
            ) {
                for (rel_path, blob, _) in unclaimed {
                    if head_blob(rel_path) == Some(*blob) {
                        base_by_language
                            .entry(*language)
                            .or_default()
                            .insert(Box::<str>::from(*rel_path));
                    }
                }
                continue;
            }
            for rel_path in demanded_claimable.iter() {
                if !base_blob_by_path.contains_key(rel_path) && head_blob(rel_path).is_none() {
                    self.delta
                        .paths
                        .entry(*language)
                        .or_default()
                        .insert(rel_path.clone());
                }
            }
            let mut asked = Vec::new();
            for entry in unclaimed {
                let (rel_path, blob, _) = entry;
                if head_blob(rel_path) != Some(*blob) {
                    asked.push(entry);
                    continue;
                }
                // The committed tree cannot have adopted what its own rules
                // ignore; the head pass counts it as added.
                if committed_ignores(rel_path) {
                    continue;
                }
                base_by_language
                    .entry(*language)
                    .or_default()
                    .insert(Box::<str>::from(*rel_path));
                let head_entries = analyzed
                    .and_then(|blobs| blobs.get(*rel_path))
                    .map(|(head_file, head_blob)| index.blob_index_keys(head_file, *head_blob));
                self.delta
                    .record_key_difference(*language, rel_path, None, head_entries);
            }
            if asked.is_empty() {
                continue;
            }
            // A path the committed rules ignore was never analyzed there, so
            // it has no base facts to look for; it still counts below as an
            // include candidate.
            let stored = match index.stored_fact_blobs(
                &asked
                    .iter()
                    .filter(|(rel_path, _, _)| !committed_ignores(rel_path))
                    .map(|(_, blob, file)| (file.clone(), *blob))
                    .collect::<Vec<_>>(),
            ) {
                Ok(stored) => stored,
                Err(error) => {
                    head.analyzer().record_query_failure(error);
                    self.delta.unenumerated.extend(
                        asked
                            .iter()
                            .map(|(rel_path, _, _)| (*language, Box::<str>::from(*rel_path))),
                    );
                    continue;
                }
            };
            for (rel_path, blob, file) in asked {
                let held = head_blob(rel_path).is_some();
                let deleted =
                    !held && claim_demanded(rel_path) && !demanded_claimable.contains(*rel_path);
                if stored.contains(blob) && !committed_ignores(rel_path) {
                    let keys = base_source(*blob)
                        .and_then(|source| index.stored_blob_index_keys(file, *blob, &source));
                    if held {
                        let head_entries = analyzed.and_then(|blobs| blobs.get(*rel_path)).map(
                            |(head_file, head_blob)| index.blob_index_keys(head_file, *head_blob),
                        );
                        base_by_language
                            .entry(*language)
                            .or_default()
                            .insert(Box::<str>::from(*rel_path));
                        self.delta
                            .record_index_difference(*language, rel_path, Some(keys), None);
                        self.delta
                            .record_key_difference(*language, rel_path, None, head_entries);
                    } else if deleted {
                        self.delta
                            .record_index_difference(*language, rel_path, Some(keys), None);
                    } else {
                        self.delta
                            .record_key_difference(*language, rel_path, Some(keys), None);
                    }
                } else if deleted {
                    self.delta
                        .paths
                        .entry(*language)
                        .or_default()
                        .insert(Box::<str>::from(*rel_path));
                }
            }
        }
    }

    /// Whether anything include-driven adoption reads differs between the
    /// committed tree and the head: an analyzed file of `language` (a source
    /// or an adopted fragment, whose includes adopt more) or a refused one
    /// that the committed tree does not hold with the same blob, a committed
    /// path of the language that already changed, a demanded claimable path
    /// only one side has, the ignore rules, or an analyzed file the committed
    /// rules ignore.
    #[allow(clippy::too_many_arguments)]
    fn adoption_inputs_moved(
        &self,
        language: Language,
        unclaimed: &[(&str, Oid, ProjectFile)],
        analyzed: Option<&HashMap<Box<str>, (ProjectFile, Oid)>>,
        refused: Option<&HashMap<Box<str>, Oid>>,
        demanded_claimable: &HashSet<Box<str>>,
        claim_demanded: &dyn Fn(&str) -> bool,
        base_blob_by_path: &HashMap<Box<str>, Oid>,
        committed_ignores: &dyn Fn(&str) -> bool,
    ) -> bool {
        let committed_with =
            |rel_path: &str, blob: Oid| base_blob_by_path.get(rel_path) == Some(&blob);
        self.delta
            .paths
            .get(&language)
            .is_some_and(|paths| !paths.is_empty())
            || analyzed.is_some_and(|blobs| {
                blobs.iter().any(|(rel_path, (_, blob))| {
                    !committed_with(rel_path, *blob) || committed_ignores(rel_path)
                })
            })
            || refused.is_some_and(|blobs| {
                blobs.iter().any(|(rel_path, blob)| {
                    !committed_with(rel_path, *blob) || committed_ignores(rel_path)
                })
            })
            || demanded_claimable
                .iter()
                .any(|rel_path| !base_blob_by_path.contains_key(rel_path))
            || unclaimed.iter().any(|(rel_path, _, _)| {
                !demanded_claimable.contains(*rel_path) && claim_demanded(rel_path)
            })
    }

    /// What moved between this comparison's head and itself: nothing.
    ///
    /// A [`ReadKey::Index`] is proved by membership in the set of names that
    /// moved between two workspaces, which is a statement about a read set
    /// recorded on the first of them. A read set the head itself recorded
    /// needs the difference between the head and the head, so its index
    /// probes hold because nothing moved, while its file keys are still
    /// checked against the same head path map. Built from this comparison's
    /// own map so that no second enumeration of the head is paid for.
    pub fn head_only(&self) -> Self {
        let mut delta = ChangedDelta::empty();
        delta.languages_without_index = self.delta.languages_without_index.clone();
        delta.refused_sources_incomplete = self.delta.refused_sources_incomplete;
        delta.without_base = self.delta.without_base;
        Self {
            delta,
            head_blobs: self.head_blobs.clone(),
        }
    }

    /// A comparison with no base, for a read set verified against the head
    /// alone, such as a protocol receipt checked against the request that
    /// serves it. No index difference can be proved, so the set is incomplete
    /// and every [`ReadKey::Index`] fails closed. It holds no head path map, so
    /// file keys read the head directly, once per path through the
    /// [`LookupMemo`]; nothing here enumerates the workspace.
    pub fn without_base() -> Self {
        let mut delta = ChangedDelta::empty();
        delta.without_base = true;
        Self {
            delta,
            head_blobs: HashMap::default(),
        }
    }

    /// Whether every changed blob's facts were enumerated and every language
    /// the two analyzers serve published a fact index.
    pub fn is_complete(&self) -> bool {
        self.delta.is_complete()
    }

    /// The changed blobs whose facts could not be enumerated, and the
    /// languages that published no fact index at all.
    pub fn incompleteness(&self) -> (&[(Language, Box<str>)], &[Language]) {
        (
            &self.delta.unenumerated,
            &self.delta.languages_without_index,
        )
    }

    /// Whether a changed file has different published entries under this key.
    pub fn contains(&self, family: IndexFamily, key: &[u8]) -> bool {
        self.delta.contains(family, key)
    }

    /// The blob the head resolves `rel_path` to in `language`, or `None` when
    /// the head does not analyze it.
    pub fn head_blob(&self, language: Language, rel_path: &str) -> Option<Oid> {
        self.head_blobs
            .get(&(language, Box::from(rel_path)))
            .copied()
    }

    /// Whether this path's blob differs between the two workspaces.
    pub fn path_changed(&self, language: Language, rel_path: &str) -> bool {
        self.delta.path_changed(language, rel_path)
    }

    /// Every workspace-relative path whose blob differs, with its language.
    /// Carries files only: the difference holds no line ranges.
    pub fn changed_paths(&self) -> impl Iterator<Item = (Language, &str)> + '_ {
        self.delta.changed_paths()
    }

    /// How many paths changed, over every language.
    pub fn changed_path_count(&self) -> usize {
        self.delta.changed_path_count()
    }
}

/// Whether the committed tree's `.bifrostignore` rules are the head's.
///
/// A committed-tree comparison asks the head whether a committed path is
/// ignored, so it classifies the committed tree with the head's rules. That
/// is the committed tree's own answer only when both trees hold the same
/// rules: an uncommitted or nested `.bifrostignore` that hides a committed
/// path would otherwise drop it from the difference, in any language
/// (#14737). The committed rules are compiled from the committed blobs by the
/// same matcher that compiles the head's, as a revision image's are, and the
/// two rule digests are compared. Any read failure is a mismatch. The
/// committed matcher is returned when the rules agree, so the comparison can
/// ask the committed tree's own rules about a path.
fn committed_ignore_rules_match(
    head: &WorkspaceAnalyzer,
    root: &Path,
    base_blobs: &[(Box<str>, Oid)],
    base_blob_by_path: &HashMap<Box<str>, Oid>,
    base_source: &dyn Fn(Oid) -> Option<String>,
) -> Option<brokk_bifrost_core::analyzer::project::BifrostIgnoreMatcher> {
    let project = head.analyzer().project();
    let head_rules = match project.ignore_rules_digest() {
        Ok(digest) => digest,
        Err(error) => {
            head.analyzer()
                .record_query_failure(std::io::Error::other(error).into());
            return None;
        }
    };
    // The rules digest names only directories that hold rules, so the
    // committed rule files alone compile the committed tree's digest; a tree
    // without one costs this scan of the listing and nothing else.
    let committed_files = base_blobs
        .iter()
        .filter(|(rel_path, _)| {
            Path::new(rel_path.as_ref()).file_name()
                == Some(std::ffi::OsStr::new(
                    brokk_bifrost_core::analyzer::project::BIFROST_IGNORE_FILE_NAME,
                ))
        })
        .map(|(rel_path, _)| {
            ProjectFile::new(
                root.to_path_buf(),
                Path::new(rel_path.as_ref()).to_path_buf(),
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    let committed_rules = brokk_bifrost_core::analyzer::project::BifrostIgnoreMatcher::build_with(
        root,
        &committed_files,
        |path| {
            let rel_path = path
                .strip_prefix(root)
                .expect("ignore-file candidates are the project root joined with a relative path");
            let rel_path = crate::path_utils::rel_path_string(&ProjectFile::new(
                root.to_path_buf(),
                rel_path.to_path_buf(),
            ));
            match base_blob_by_path.get(rel_path.as_str()) {
                Some(blob) => base_source(*blob).map(Some).ok_or_else(|| {
                    std::io::Error::other(format!("committed ignore file {rel_path} is unreadable"))
                }),
                None => Ok(None),
            }
        },
    );
    match committed_rules {
        // A claim derivation filtered its adoption with the rules it read
        // then, which need not be the project's current ones.
        Ok(rules) => (rules.rules_digest() == head_rules
            && head
                .analyzer()
                .workspace_fact_indexes()
                .into_iter()
                .filter_map(|index| index.claim_ignore_rules_digest())
                .all(|digest| digest == rules.rules_digest()))
        .then_some(rules),
        Err(error) => {
            head.analyzer()
                .record_query_failure(std::io::Error::other(error).into());
            None
        }
    }
}

/// One fact index per language an analyzer publishes.
fn fact_indexes_by_language(
    analyzer: &WorkspaceAnalyzer,
) -> HashMap<Language, &dyn WorkspaceFactIndex> {
    analyzer
        .analyzer()
        .workspace_fact_indexes()
        .into_iter()
        .map(|index| (index.fact_index_language(), index))
        .collect()
}

/// One language's analyzed paths, by their normalized workspace-relative
/// spelling -- the one name a base export and a head checkout agree on.
/// None when the language's listing could not be read; see
/// [`WorkspaceFactIndex::analyzed_blobs`].
///
/// The paths come from the workspace's one retained listing for the language
/// ([`IAnalyzer::analyzed_files_for_language`]), not from a listing of the
/// index's own, so a warm request derives none (#14587).
fn blob_map(
    workspace: &WorkspaceAnalyzer,
    index: &dyn WorkspaceFactIndex,
) -> Option<HashMap<Box<str>, (ProjectFile, Oid)>> {
    #[cfg(any(test, feature = "test-support"))]
    update_delta_event(UpdateDeltaEvent::FullListing(index.fact_index_language()));
    Some(
        index
            .blobs_of_listing(&|| {
                workspace
                    .analyzer()
                    .analyzed_files_for_language(index.fact_index_language())
            })?
            .into_iter()
            .map(|(file, blob)| {
                (
                    Box::from(crate::path_utils::rel_path_string(&file).as_str()),
                    (file, blob),
                )
            })
            .collect(),
    )
}

/// Request-local admission for exactly the supplied language/path pairs. Each
/// endpoint owns preparation and OID resolution; the store admits all selected
/// keys in one batch. No workspace listing or retained relation is constructed.
type AdmittedBlobMap = HashMap<Box<str>, (ProjectFile, Oid)>;
type BlobProjection = HashMap<Language, Option<AdmittedBlobMap>>;

#[doc(hidden)]
fn admitted_blob_projection(
    workspace: &WorkspaceAnalyzer,
    paths: &HashMap<Language, Vec<ProjectFile>>,
    read: &dyn UpdateProjectionReadApi,
) -> BlobProjection {
    if workspace.analyzer().has_selected_path_evidence_denials() {
        return paths.keys().map(|language| (*language, None)).collect();
    }
    let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
    let indexes = fact_indexes_by_language(workspace);
    let mut prepared = HashMap::default();
    let mut generations = HashMap::default();
    let mut keys = Vec::new();
    for (language, paths) in paths {
        let candidates = match indexes.get(language) {
            Some(index) => index.analyzed_blob_candidates_in(paths, read),
            None => Some(Vec::new()),
        };
        let validated = candidates.as_ref().map_or(0, |candidates| {
            candidates
                .iter()
                .filter(|candidate| !candidate.authoritative)
                .map(|candidate| &candidate.key)
                .collect::<HashSet<_>>()
                .len()
        });
        crate::profiling::note_with(|| {
            format!(
                "update_delta.admission[{language:?}] requested={} validated={validated}",
                paths.len()
            )
        });
        #[cfg(any(test, feature = "test-support"))]
        update_delta_event(UpdateDeltaEvent::Admission {
            language: *language,
            requested: paths.len(),
            validated,
        });
        if let Some(selected) = indexes
            .get(language)
            .and_then(|index| index.projection_generations())
        {
            for (storage_language, generation) in selected {
                if let Some(previous) = generations.insert(storage_language.clone(), *generation) {
                    assert_eq!(
                        previous, *generation,
                        "one endpoint selects one generation per storage language"
                    );
                }
            }
        }
        if let Some(candidates) = &candidates {
            keys.extend(
                candidates
                    .iter()
                    .filter(|candidate| !candidate.authoritative)
                    .map(|candidate| candidate.key.clone()),
            );
        }
        prepared.insert(*language, candidates);
    }
    let mut seen = HashSet::default();
    keys.retain(|key| seen.insert(key.clone()));
    let present = if keys.is_empty() {
        Some(HashSet::default())
    } else {
        match read.parsed_blob_keys(&keys, &generations) {
            Ok(present) => Some(present),
            Err(error) => {
                workspace.analyzer().record_query_failure(error);
                None
            }
        }
    };
    prepared
        .into_iter()
        .map(|(language, candidates)| {
            let blobs = candidates.and_then(|candidates| {
                if !indexes.contains_key(&language) {
                    return Some(HashMap::default());
                }
                let present = present.as_ref()?;
                let index = indexes.get(&language)?;

                let blobs = candidates
                    .into_iter()
                    .filter(|candidate| candidate.authoritative || present.contains(&candidate.key))
                    .filter_map(|candidate| {
                        let oid = index.admitted_blob_oid(&candidate.file)?;
                        Some((
                            Box::from(crate::path_utils::rel_path_string(&candidate.file).as_str()),
                            (candidate.file, oid),
                        ))
                    })
                    .collect();
                (!scope.captured_read_incompleteness().iter().any(|reason| {
                    matches!(
                        reason,
                        crate::analyzer::QueryReadIncomplete::StoreFailure(_)
                            | crate::analyzer::QueryReadIncomplete::InternalInvariant(_)
                            | crate::analyzer::QueryReadIncomplete::Cancelled
                    )
                }))
                .then_some(blobs)
            });
            (language, blobs)
        })
        .collect()
}

/// The bounded limits a replayed lookup re-runs its funnel under.
///
/// A reusable unit only ever carries complete answers (the exhaustiveness rule
/// of the plan), so replaying under the caller's full limits reproduces the
/// recorded answer whenever the content did not move. A narrower replay would
/// truncate where the recording did not and report a change that is really a
/// budget artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LookupReplayLimits {
    /// The call-relation funnel's own limits, for `callers` and `callees`.
    pub call_relations: CallRelationLimits,
    /// Full structural fact/source allowance that produced the receipt.
    pub structural: crate::analyzer::structural::provider::StructuralRecoveredInventoryLimits,
    /// How many files one usage query may reach.
    pub max_usage_files: usize,
    /// How many usages one usage query may retain.
    pub max_usages: usize,
    /// Caps the one-file source read proving a NoHead or StaleEpoch answer.
    pub stored_semantic_ir_source_bytes: usize,
    /// The semantic work one dispatch replay may charge.
    pub semantic: SemanticWork,
}

impl Default for LookupReplayLimits {
    /// The limits an interactive read runs under, which is the widest set the
    /// funnels publish as their own defaults.
    fn default() -> Self {
        Self {
            call_relations: CallRelationLimits {
                receiver_budget: Default::default(),
                max_files: usize::MAX,
                max_source_bytes: usize::MAX,
                max_candidates: usize::MAX,
            },
            structural: Default::default(),
            max_usage_files: DEFAULT_MAX_FILES,
            max_usages: DEFAULT_MAX_USAGES,
            stored_semantic_ir_source_bytes: usize::MAX,
            semantic: SemanticWork::default_limits(),
        }
    }
}

/// The head's answer to a recorded procedure-summary read.
///
/// The summary repository lives in `brokk-bifrost-flow`, which depends on this
/// crate, so verification cannot reach it from here. Whoever owns the head's
/// repository supplies this instead, and answers through the same lookup the
/// recording was announced from, so both sides fold the same digest.
pub trait SummaryAnswers {
    /// The head's workspace authority digest. None means the caller cannot
    /// answer, so verification must recompute rather than retain the product.
    fn workspace_fact(
        &self,
        _family: WorkspaceFactFamily,
        _language: Language,
        _subject: &FactSubject,
    ) -> Option<StableDigest> {
        None
    }

    /// An optional retained-content comparison for `identity`.
    ///
    /// A present, non-absent digest different from the recorded digest
    /// invalidates the read. `None` or the ledger's absent digest adds no
    /// additional invalidation. The complete producer and dependency reads
    /// must verify independently.
    ///
    /// `None` means the head cannot answer the question, for example because
    /// no repository is available or differing contents are retained under
    /// one identity. The absent digest means it retains nothing.
    fn summary_content(&self, identity: StableDigest) -> Option<StableDigest>;
}

/// The answer source for a verification holding no summary repository.
///
/// It supplies no retained-content comparison and does not itself force
/// recomputation. The complete producer and dependency reads must verify
/// independently.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSummaryAnswers;

impl SummaryAnswers for NoSummaryAnswers {
    fn summary_content(&self, _identity: StableDigest) -> Option<StableDigest> {
        None
    }
}

/// Request-owned, language-neutral typed memos for bounded language lookups:
/// one registry per (domain, analyzer), charged to that analyzer's owner.
pub type OwnedLookupMemo = brokk_bifrost_core::domain_memo::DomainMemoRegistry;

/// A replay's content answer and the independent admission of its evidence.
/// Only a successful probe may report a genuine absence. In particular, a
/// failed probe is never the cold-summary `Answer(None)` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupReplayAnswer {
    Answer(Option<StableDigest>),
    Unavailable,
}

// Distinct proof questions share identity encoding but cannot share admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum LookupReplayRoute {
    Generic,
    Outgoing,
}

/// Replayed lookup answers, keyed by the question and its replay limits.
///
/// Verification asks the same question once per unit that recorded it, and a
/// policy with many units asks it many times. The memo is the caller's, not a
/// global cache, so its lifetime is exactly one head evaluation and no answer
/// outlives the workspace it was computed against.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OutgoingCoverageKey {
    question: LookupQuestion,
    limits: LookupReplayLimits,
}

impl OutgoingCoverageKey {
    fn new(question: LookupQuestion, limits: LookupReplayLimits) -> Self {
        Self { question, limits }
    }
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for OutgoingCoverageKey {
    fn retained_bytes(&self) -> usize {
        let mut heap = brokk_bifrost_store_api::cache_budget::RetainedHeap::allocated();
        brokk_bifrost_store_api::cache_budget::retained_lookup_question(&mut heap, &self.question);
        // `limits` is Copy (inline scalars only), covered by `size_of::<Self>()`.
        std::mem::size_of::<Self>().saturating_add(heap.bytes())
    }
}

#[derive(Debug)]
struct OutgoingCoverageEntry {
    identity: StableDigest,
    coverage: crate::analyzer::query_content::CauseCoverage,
}

impl brokk_bifrost_core::retention_budget::RetainedBytes for OutgoingCoverageEntry {
    fn retained_bytes(&self) -> usize {
        (std::mem::size_of::<Self>()
            - std::mem::size_of::<crate::analyzer::query_content::CauseCoverage>())
        .saturating_add(self.coverage.retained_bytes())
    }
}

/// What one full-authority exact absence probe concluded for a path. Only
/// [`FullAbsenceVerdict::ProvenAbsent`] licenses replaying a `PathAbsent`
/// receipt; a refusal is retained so a repeated path in the same pass does not
/// pay for the same unprovable probe again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FullAbsenceVerdict {
    ProvenAbsent,
    Refused,
}

/// Full-authority exact absence probes already paid for in one verification
/// pass, keyed by the full authority's own view identity and the path.
///
/// The key is the full authority's identity alone, because the cached verdict
/// is a function of that authority and the path and of nothing else: the
/// selected view's own checks run uncached on every call, before the wider
/// probe is reached. So a scoped view that cannot stamp itself, such as a
/// language configuration selection over a subset, still shares one probe
/// across the units of a pass.
///
/// The key holds a view identity, never an address: a stamp is the owner's own
/// revision of the view it names, so an entry can never be read back for a
/// different view that happens to reuse a freed allocation. An unstamped full
/// authority is never cached, because no identity of it can be compared, and
/// its probe is paid on every call.
#[derive(Debug, Default)]
pub(crate) struct FullAbsenceMemo {
    verdicts: HashMap<
        (
            brokk_bifrost_core::analyzer::project::ProjectViewStamp,
            Box<str>,
        ),
        FullAbsenceVerdict,
    >,
}

impl FullAbsenceMemo {
    fn verdict(
        &mut self,
        full: &brokk_bifrost_core::analyzer::project::ProjectViewStamp,
        rel_path: &str,
    ) -> Option<FullAbsenceVerdict> {
        self.verdicts.get(&(full.clone(), rel_path.into())).copied()
    }

    fn record(
        &mut self,
        full: brokk_bifrost_core::analyzer::project::ProjectViewStamp,
        rel_path: &str,
        verdict: FullAbsenceVerdict,
    ) {
        self.verdicts.insert((full, rel_path.into()), verdict);
    }
}

/// Why a recorded [`ReadKey::PathAbsent`] receipt cannot be replayed against
/// this head. Every variant is a refusal: absence is never assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathAbsentRefusal {
    /// An untagged native-manifest receipt cannot say which authority answered.
    AmbiguousMetadataReceipt,
    /// The selected path has no reusable content identity in this generation.
    EvidenceDenied,
    /// The head has a blob at the path the receipt recorded as absent.
    PresentInHead(Oid),
    /// The selected view, or the wider authority a scoped view must also
    /// consult, cannot prove the path absent.
    Unproven,
}

/// Decide whether a recorded absence of `rel_path` still holds.
///
/// Selected absence answers only for the selected view. When that view is a
/// subset of a wider authority, a path it does not select can still exist in
/// the authority, and the receipt that recorded absence was recorded about the
/// workspace, not about the subset. So a subset view proves absence twice:
/// once in its own view, then in the full authority it was scoped from. A
/// pinned view has no authority for the moment it captured other than its own
/// frozen membership, so it never reaches the wider probe.
///
/// Only the wider probe is shared across the calls of one pass, and only
/// under the full authority's own view identity: the selected view is
/// re-checked on every call, so a selected view that changes while a pass
/// runs can never be answered from an entry recorded for another one.
pub(crate) fn prove_path_absent(
    analyzer: &dyn IAnalyzer,
    language: Language,
    rel_path: &str,
    head_blob: impl FnOnce() -> Option<Oid>,
    full_absence: Option<&mut FullAbsenceMemo>,
) -> Result<(), PathAbsentRefusal> {
    use brokk_bifrost_core::analyzer::project::{ProjectBuildAuthority, SelectedPathAbsence};
    if super::derivation_host::untagged_metadata_receipt_is_ambiguous(analyzer, language, rel_path)
    {
        return Err(PathAbsentRefusal::AmbiguousMetadataReceipt);
    }
    if analyzer.selected_path_evidence_denied(language, Path::new(rel_path)) {
        return Err(PathAbsentRefusal::EvidenceDenied);
    }
    if let Some(blob) = head_blob() {
        return Err(PathAbsentRefusal::PresentInHead(blob));
    }
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        let project = analyzer.project_for_language(language);
        if project.file_by_rel_path(Path::new(rel_path)).is_some()
            || project.probe_selected_path_absence(Path::new(rel_path))
                != SelectedPathAbsence::Absent
        {
            return Err(PathAbsentRefusal::Unproven);
        }
        if !project.is_live_sources_subset() {
            return Ok(());
        }
        if project.is_pinned_view() {
            return Err(PathAbsentRefusal::Unproven);
        }
        let ProjectBuildAuthority::Full { project: full, .. } = project.build_authority() else {
            return Err(PathAbsentRefusal::Unproven);
        };
        // The language-specific denial and the selected view above are decided
        // per key; only the physical probe of the wider authority is shared,
        // and it is shared under that authority's own identity alone.
        let full_stamp = full.view_stamp();
        let verdict = match (full_absence, full_stamp) {
            (Some(memo), Some(full_stamp)) => match memo.verdict(&full_stamp, rel_path) {
                Some(cached) => cached,
                None => {
                    let verdict = probe_full_absence(full, rel_path);
                    memo.record(full_stamp, rel_path, verdict);
                    verdict
                }
            },
            _ => probe_full_absence(full, rel_path),
        };
        match verdict {
            FullAbsenceVerdict::ProvenAbsent => Ok(()),
            FullAbsenceVerdict::Refused => Err(PathAbsentRefusal::Unproven),
        }
    })
}

fn probe_full_absence(
    full: &dyn brokk_bifrost_core::analyzer::project::Project,
    rel_path: &str,
) -> FullAbsenceVerdict {
    match full.probe_exact_path_absence(Path::new(rel_path)) {
        brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent => {
            FullAbsenceVerdict::ProvenAbsent
        }
        brokk_bifrost_core::analyzer::project::ProjectPathAbsence::PresentOrUnproven => {
            FullAbsenceVerdict::Refused
        }
    }
}

#[derive(Default)]
pub struct LookupMemo {
    drop_inventory: Option<OwnedLookupMemo>,
    answers: HashMap<
        (
            LookupReplayRoute,
            LookupKind,
            LookupQuestion,
            Option<LookupReplayLimits>,
        ),
        LookupReplayAnswer,
    >,
    /// Paid answers and live witnesses for successful outgoing lookups. A
    /// cached byte verdict does not authorize reuse after its JVM registration
    /// changes, and region eviction drops the digest and its witnesses together.
    outgoing_coverage_region: Option<
        brokk_bifrost_core::retention_budget::BudgetRegion<
            OutgoingCoverageKey,
            OutgoingCoverageEntry,
        >,
    >,
    lookups_replayed: usize,
    /// Replays charged against `max_replays`; see `replay_charges_scan_budget`.
    charged_replays: usize,
    max_replays: Option<usize>,
    replay_budget_exceeded: bool,
    replay_elapsed: Duration,
    selection_request:
        Option<std::sync::Arc<brokk_bifrost_core::analyzer::outer_request::OuterRequest>>,
    raw_blobs: HashMap<(Language, Box<str>), Result<Option<Oid>, ()>>,
    /// Full-authority exact absence probes already paid for in this pass.
    full_absence: FullAbsenceMemo,
    /// Build-authority metadata answers already resolved in this pass, keyed
    /// like the recorded question. `None` is an unproved answer.
    metadata_answers: HashMap<(Language, Box<str>), Option<StableDigest>>,
    /// Content-gap acquisitions already verified in this pass; callers that
    /// share a fill share one verdict instead of re-hashing per caller.
    verified_inputs: crate::analyzer::query_content::VerifiedInputs,
}

impl std::fmt::Debug for LookupMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupMemo")
            .field("drop_inventory", &self.drop_inventory)
            .field("answers", &self.answers)
            .field(
                "outgoing_coverage_region",
                &self
                    .outgoing_coverage_region
                    .as_ref()
                    .map(|region| (region.name(), region.namespace(), region.stats())),
            )
            .field("lookups_replayed", &self.lookups_replayed)
            .field("charged_replays", &self.charged_replays)
            .field("max_replays", &self.max_replays)
            .field("replay_budget_exceeded", &self.replay_budget_exceeded)
            .field("replay_elapsed", &self.replay_elapsed)
            .field("selection_request", &self.selection_request)
            .field("raw_blobs", &self.raw_blobs)
            .field("full_absence", &self.full_absence)
            .field("metadata_answers", &self.metadata_answers)
            .field("verified_inputs", &self.verified_inputs)
            .finish()
    }
}

impl Drop for LookupMemo {
    fn drop(&mut self) {
        if let Some(region) = &self.outgoing_coverage_region {
            region.invalidate_all();
        }
    }
}

impl LookupMemo {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a memo that refuses any replay miss once `max_replays` replays
    /// have already been executed, so mid-unit cache evictions or refused
    /// admissions cannot push a verification pass past its replay budget.
    pub fn with_max_replays(max_replays: usize) -> Self {
        let mut memo = Self::default();
        memo.max_replays = Some(max_replays);
        memo
    }

    /// Whether a replay miss was refused because `max_replays` was already
    /// reached.
    pub fn replay_budget_exceeded(&self) -> bool {
        self.replay_budget_exceeded
    }

    fn try_record_lookup_replay(&mut self, kind: LookupKind) -> bool {
        if self
            .max_replays
            .is_some_and(|limit| self.charged_replays >= limit)
        {
            self.replay_budget_exceeded = true;
            return false;
        }
        self.charged_replays += 1;
        self.lookups_replayed += 1;
        count_lookup_replay(kind);
        true
    }

    pub(crate) fn external_selection_answer<'a>(
        &mut self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        authorities: impl FnOnce() -> Vec<
            &'a dyn brokk_bifrost_core::analyzer::external_selection::ExternalSelectionAuthority,
        >,
        question: &LookupQuestion,
        cancellation: &CancellationToken,
    ) -> LookupReplayAnswer {
        use brokk_bifrost_core::analyzer::external_selection::SelectionRetry;
        use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
        let key = (
            LookupReplayRoute::Generic,
            LookupKind::ExternalSelection,
            question.clone(),
            None,
        );
        if let Some(answer) = self.answers.get(&key) {
            return *answer;
        }
        if !self.try_record_lookup_replay(LookupKind::ExternalSelection) {
            return LookupReplayAnswer::Unavailable;
        }
        let ((answer, cancelled), admissible) = with_quiet_read_verification(analyzer, || {
            let request = self.selection_request.get_or_insert_with(|| {
                let request = OuterRequest::new();
                // A replay is not bound to the request whose reads it
                // verifies: membership may have moved since. It pins the
                // head's own generation listing, so it reads the view the
                // head's queries read instead of walking, and a successor
                // generation answers from the listing that moved.
                request.bind_manual_listing(|| analyzer.manual_listing_for_replay());
                request
            });
            let authorities = authorities();
            let answer = if let LookupQuestion::ExternalSelection { question_digest } = question {
                authorities
                    .iter()
                    .find_map(|authority| {
                        authority
                            .questions()
                            .into_iter()
                            .find(|q| q.digest == *question_digest)
                            .map(|q| {
                                authority.answer(
                                    request,
                                    &q,
                                    &SelectionRetry::default(),
                                    cancellation,
                                )
                            })
                    })
                    .and_then(Result::ok)
                    .filter(|a| a.replayable())
                    .map(|a| StableDigest::from_array(a.answer_digest))
            } else {
                None
            };
            (answer, cancellation.is_cancelled())
        });
        let answer = if admissible && !cancelled {
            LookupReplayAnswer::Answer(answer)
        } else {
            LookupReplayAnswer::Unavailable
        };
        // A cancelled external selection has always been retryable in this memo.
        if !cancelled {
            self.answers.insert(key, answer);
        }
        answer
    }

    fn derivation_answer(
        &mut self,
        head: &WorkspaceAnalyzer,
        kind: LookupKind,
        question: &LookupQuestion,
        limits: LookupReplayLimits,
    ) -> LookupReplayAnswer {
        let key = (
            LookupReplayRoute::Generic,
            kind,
            question.clone(),
            Some(limits),
        );
        if let Some(answer) = self.answers.get(&key) {
            return *answer;
        }
        if !self.try_record_lookup_replay(kind) {
            return LookupReplayAnswer::Unavailable;
        }
        let started = Instant::now();
        let (answer, admissible) =
            with_quiet_read_verification(head.analyzer(), || match (kind, question) {
                (LookupKind::Derivation(kind), LookupQuestion::Derivation(question)) => {
                    use crate::analyzer::derivation_host::{ReplayResult, VerifiedReplay};
                    match head.replay_derivation_for_verification(kind, question) {
                        VerifiedReplay::Answer(ReplayResult::Identity(identity)) => {
                            LookupReplayAnswer::Answer(Some(identity.0))
                        }
                        VerifiedReplay::Answer(ReplayResult::Missing(_)) => {
                            LookupReplayAnswer::Answer(None)
                        }
                        VerifiedReplay::Inadmissible => LookupReplayAnswer::Unavailable,
                    }
                }
                _ => LookupReplayAnswer::Answer(None),
            });
        self.replay_elapsed += started.elapsed();
        let answer = if admissible {
            answer
        } else {
            LookupReplayAnswer::Unavailable
        };
        // A clean missing recipe/answer remains retryable; failed evidence can
        // never become an admitted success merely by hitting the memo.
        if !matches!(answer, LookupReplayAnswer::Answer(None)) {
            self.answers.insert(key, answer);
        }
        answer
    }

    fn callees_answer(
        &mut self,
        head: &WorkspaceAnalyzer,
        question: &LookupQuestion,
        limits: LookupReplayLimits,
    ) -> LookupReplayAnswer {
        let key = (
            LookupReplayRoute::Outgoing,
            LookupKind::Callees,
            question.clone(),
            Some(limits),
        );
        if let Some(answer) = self.answers.get(&key) {
            debug_assert_eq!(*answer, LookupReplayAnswer::Unavailable);
            return *answer;
        }
        let coverage_key = OutgoingCoverageKey::new(question.clone(), limits);
        if let Some(retained) = self
            .outgoing_coverage_region
            .as_ref()
            .and_then(|region| region.get(&coverage_key))
        {
            // A complete outgoing answer carries no completion witnesses, so its
            // currentness check reads nothing. The enclosing verification scope
            // already checks head registration and cancellation; opening a
            // nested quiet registration here would only repeat that work for an
            // empty check on every shared hit.
            if retained.coverage.owners().next().is_none() {
                return LookupReplayAnswer::Answer(Some(retained.identity));
            }
            let (current, admissible) = with_quiet_read_verification(head.analyzer(), || {
                retained
                    .coverage
                    .inputs_current(head.analyzer(), &mut self.verified_inputs)
            });
            if current && admissible {
                return LookupReplayAnswer::Answer(Some(retained.identity));
            }
            // The stale witness can never validate again after its registration
            // is replaced or invalidated; drop it from the region so the next
            // lookup in this pass recomputes and can cache a fresh acquisition.
            drop(retained);
            if let Some(region) = &self.outgoing_coverage_region {
                region.invalidate(&coverage_key);
            }
            return LookupReplayAnswer::Unavailable;
        }
        if !self.try_record_lookup_replay(LookupKind::Callees) {
            return LookupReplayAnswer::Unavailable;
        }
        let started = Instant::now();
        let verified_inputs = &mut self.verified_inputs;
        let mut coverage = None;
        let (answer, admissible) = with_quiet_read_verification(head.analyzer(), || {
            // Acquisition, declaration lookup and guard teardown stay strict;
            // only the outgoing owner may certify its own typed completion.
            let scope = AnalyzerQueryScope::new(head.analyzer());
            let Some(caller) = replayed_declaration(head.analyzer(), question) else {
                return LookupReplayAnswer::Answer(None);
            };
            match CallRelationService::verify_outgoing_answer(
                head.analyzer(),
                scope.token(),
                &caller,
                limits.call_relations,
                None,
                verified_inputs,
            ) {
                crate::analyzer::usages::call_relations::OutgoingReplay::Identity(
                    identity,
                    witnesses,
                ) => {
                    coverage = Some((identity, witnesses));
                    LookupReplayAnswer::Answer(Some(identity))
                }
                crate::analyzer::usages::call_relations::OutgoingReplay::Unavailable => {
                    LookupReplayAnswer::Unavailable
                }
            }
        });
        self.replay_elapsed += started.elapsed();
        let answer = if admissible {
            answer
        } else {
            LookupReplayAnswer::Unavailable
        };
        match answer {
            LookupReplayAnswer::Answer(None) => {}
            LookupReplayAnswer::Answer(Some(_)) => {
                let (identity, coverage) =
                    coverage.expect("admissible outgoing identity carries its coverage");
                if let Some(store) = head.store() {
                    let region = self.outgoing_coverage_region.get_or_insert_with(|| {
                        store
                            .retention_budget()
                            .region("lookup-outgoing-coverage", None)
                    });
                    match region.insert(coverage_key, OutgoingCoverageEntry { identity, coverage })
                    {
                        // Drop the caller handle immediately so the region owns
                        // the sole reference and eviction frees the charge and
                        // witnesses together.
                        brokk_bifrost_core::retention_budget::BudgetedValue::Retained(retained) => {
                            drop(retained);
                        }
                        // Budget refusal means this outgoing answer is not
                        // retained: return the answer for this lookup without
                        // keeping uncharged coverage in the memo, so a later
                        // lookup recomputes.
                        brokk_bifrost_core::retention_budget::BudgetedValue::RequestOwned {
                            value,
                            cause: _,
                        } => drop(value),
                    }
                }
            }
            LookupReplayAnswer::Unavailable => {
                if let Some(region) = &self.outgoing_coverage_region {
                    region.invalidate(&coverage_key);
                }
                self.answers.insert(key, answer);
            }
        }
        answer
    }

    /// Exercise the dedicated owner alongside the generic strict reader in
    /// real language integration regressions.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn outgoing_answer_for_test(
        &mut self,
        head: &WorkspaceAnalyzer,
        question: &LookupQuestion,
        limits: LookupReplayLimits,
    ) -> LookupReplayAnswer {
        self.callees_answer(head, question, limits)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn evict_outgoing_coverage_for_test(&self) {
        if let Some(region) = &self.outgoing_coverage_region {
            region.evict_all_for_test();
        }
    }

    /// Test-only: drive one captured receipt's coverage currentness through
    /// this pass's VerifiedInputs.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn receipt_inputs_current_for_test(
        &mut self,
        analyzer: &dyn IAnalyzer,
        receipt: &crate::analyzer::i_analyzer::QueryReadReceipt,
    ) -> bool {
        receipt
            .completion()
            .coverage
            .inputs_current(analyzer, &mut self.verified_inputs)
    }

    /// The head's blob at one recorded path, read at most once per head
    /// evaluation. Verification must not record its own project reads.
    /// The head's build-authority answer digest for one recorded metadata
    /// path, resolved at most once per verification pass. `None` means the
    /// authority could not prove an answer.
    fn metadata_answer(
        &mut self,
        head: &WorkspaceAnalyzer,
        language: Language,
        rel_path: &str,
    ) -> Option<StableDigest> {
        *self
            .metadata_answers
            .entry((language, rel_path.into()))
            .or_insert_with(|| {
                crate::analyzer::workspace_authority::metadata_path_digest(
                    head.analyzer(),
                    language,
                    rel_path,
                )
            })
    }

    fn head_blob(
        &mut self,
        head: &WorkspaceAnalyzer,
        changed: &ChangedFacts,
        language: Language,
        rel_path: &str,
    ) -> Result<Option<Oid>, ()> {
        if head
            .analyzer()
            .selected_path_evidence_denied(language, Path::new(rel_path))
        {
            return Err(());
        }
        if let Some(blob) = changed.head_blob(language, rel_path) {
            return Ok(Some(blob));
        }
        *self
            .raw_blobs
            .entry((language, rel_path.into()))
            .or_insert_with(|| {
                brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                    head_path_blob(head, language, rel_path).map_err(|_| ())
                })
            })
    }

    /// Resident entries currently held across the answer map and the bounded
    /// outgoing-coverage region. Use [`Self::lookups_replayed`] for replay work
    /// accounting and budgets, which must remain monotonic under eviction.
    pub fn len(&self) -> usize {
        self.answers.len()
            + self
                .outgoing_coverage_region
                .as_ref()
                .map_or(0, |region| region.stats().entries)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Monotonic count of lookup replays executed by this memo, independent of
    /// whether the resulting entry fit in or remained resident in any cache.
    pub fn lookups_replayed(&self) -> usize {
        self.lookups_replayed
    }

    /// The replays charged against `max_replays`: those that may open a
    /// source file (`replay_charges_scan_budget`). At most
    /// [`Self::lookups_replayed`].
    pub fn charged_replays(&self) -> usize {
        self.charged_replays
    }

    /// Time spent executing distinct lookup replays against the workspace.
    pub fn replay_elapsed(&self) -> Duration {
        self.replay_elapsed
    }

    /// The head's answer to one question, replaying it at most once.
    pub fn answer(
        &mut self,
        head: &WorkspaceAnalyzer,
        kind: LookupKind,
        question: &LookupQuestion,
        limits: LookupReplayLimits,
        summaries: &dyn SummaryAnswers,
    ) -> LookupReplayAnswer {
        let read_ledger_attached = crate::analyzer::read_attribution_records_reads(|| {
            head.analyzer().read_ledger_attached()
        });
        if read_ledger_attached {
            head.analyzer().record_unattributed_read();
        }
        debug_assert!(
            !read_ledger_attached,
            "lookup verification is outside product captures"
        );
        self.answer_for_verification(head, kind, question, limits, summaries)
    }

    // The public entry checks product captures. Actual verification already
    // owns an isolated provisional ledger and uses the same computation here.
    fn answer_for_verification(
        &mut self,
        head: &WorkspaceAnalyzer,
        kind: LookupKind,
        question: &LookupQuestion,
        limits: LookupReplayLimits,
        summaries: &dyn SummaryAnswers,
    ) -> LookupReplayAnswer {
        if let Some(answer) = self.answers.get(&(
            LookupReplayRoute::Generic,
            kind,
            question.clone(),
            Some(limits),
        )) {
            return *answer;
        }
        let charged = replay_charges_scan_budget(kind, question);
        if !charged {
            self.lookups_replayed += 1;
            count_lookup_replay(kind);
        } else if !self.try_record_lookup_replay(kind) {
            return LookupReplayAnswer::Unavailable;
        }
        let started = Instant::now();
        if kind == LookupKind::WorkspaceFact
            && let LookupQuestion::WorkspaceFact {
                family:
                    WorkspaceFactFamily::WorkspaceFileListing
                    | WorkspaceFactFamily::WorkspaceFileInventory,
                language: Language::None,
                subject: FactSubject::Whole,
            } = question
        {
            let (pair, admissible) = with_quiet_read_verification(head.analyzer(), || {
                super::workspace_authority::workspace_file_set_answers(head.analyzer().project())
                    .ok()
            });
            for (family, answer) in [
                (
                    WorkspaceFactFamily::WorkspaceFileListing,
                    pair.map(|pair| pair.listing),
                ),
                (
                    WorkspaceFactFamily::WorkspaceFileInventory,
                    pair.map(|pair| pair.inventory),
                ),
            ] {
                self.answers.insert(
                    (
                        LookupReplayRoute::Generic,
                        kind,
                        LookupQuestion::WorkspaceFact {
                            family,
                            language: Language::None,
                            subject: FactSubject::Whole,
                        },
                        Some(limits),
                    ),
                    if admissible {
                        LookupReplayAnswer::Answer(answer)
                    } else {
                        LookupReplayAnswer::Unavailable
                    },
                );
            }
            self.replay_elapsed += started.elapsed();
            return self.answers[&(
                LookupReplayRoute::Generic,
                kind,
                question.clone(),
                Some(limits),
            )];
        }
        let (answer, admissible) = with_quiet_read_verification(head.analyzer(), || {
            if matches!(
                kind,
                LookupKind::RustDropInventory | LookupKind::RustDropSubject
            ) {
                crate::analyzer::languages::language_support_for_hook(
                    Language::Rust,
                    "replay_owned_lookup",
                )
                .and_then(|support| {
                    // The head's own owner pays for the inventories it keeps.
                    if self.drop_inventory.is_none() {
                        self.drop_inventory = head
                            .store()
                            .map(|store| OwnedLookupMemo::new(store.retention_budget()));
                    }
                    let memo = self.drop_inventory.as_ref()?;
                    support.replay_owned_lookup(
                        head,
                        kind,
                        question,
                        limits.semantic.nested_entries,
                        memo,
                    )
                })
            } else {
                replay_lookup(head, kind, question, limits, summaries)
            }
        });
        let answer = if admissible {
            LookupReplayAnswer::Answer(answer)
        } else {
            LookupReplayAnswer::Unavailable
        };
        self.replay_elapsed += started.elapsed();
        // Usages returns None for a refused coverage certificate as well as
        // a missing declaration. A refused query never becomes a memo fill.
        // An uncharged replay that saw an operational failure stays
        // retryable: a later unit asking again costs no scan budget.
        if (kind != LookupKind::Usages || matches!(answer, LookupReplayAnswer::Answer(Some(_))))
            && (charged || !matches!(answer, LookupReplayAnswer::Unavailable))
        {
            self.answers.insert(
                (
                    LookupReplayRoute::Generic,
                    kind,
                    question.clone(),
                    Some(limits),
                ),
                answer,
            );
        }
        answer
    }
}

/// Re-run one recorded lookup against `head` and return the digest of what it
/// answered, or `None` when the question no longer resolves there.
///
/// This is the same funnel the recording crossed, under an ordinary query
/// scope with no ledger attached, and the answer digest is computed by the
/// same helper the recording used -- never by a second rendering of the same
/// answer, which could disagree and would make every unit look changed.
///
/// `None` is a verdict, not an error: a declaration that no longer exists, a
/// file that left the analyzed set, or an artifact whose fingerprint moved are
/// all cases where the head has no answer to the question that was asked, and
/// a unit that depended on the old answer must be recomputed.
/// Replay a certified probe against every delegate named by its question.
/// Incomplete reads are deliberately not certified: their operational state
/// cannot be reconstructed from a partial declaration set alone.
pub fn certified_definition_answer_digest(
    analyzer: &dyn IAnalyzer,
    question: &LookupQuestion,
) -> Option<StableDigest> {
    let LookupQuestion::CertifiedDefinition {
        kind,
        name,
        delegates,
        normalization_version,
    } = question
    else {
        return None;
    };
    if delegates.is_empty() || !delegates.windows(2).all(|pair| pair[0] < pair[1]) {
        return None;
    }
    if (*kind == CertifiedDefinitionKind::NormalizedTail)
        != (*normalization_version == Some(DEFINITION_NORMALIZED_TAIL_VERSION))
    {
        return None;
    }
    let actual: Vec<_> = analyzer.languages().into_iter().collect();
    if actual != *delegates {
        return None;
    }
    if !analyzer.has_complete_symbol_lookup_index() {
        return None;
    }
    let answer = match kind {
        CertifiedDefinitionKind::Exact => analyzer.get_definitions(name),
        CertifiedDefinitionKind::NormalizedTail => {
            // The question already holds the normalized key; do not normalize it again.
            let indexes = analyzer.workspace_fact_indexes();
            let mut answer = Vec::new();
            for language in delegates {
                let index = indexes
                    .iter()
                    .find(|index| index.fact_index_language() == *language)?;
                answer.extend(index.normalized_tail_candidates(name)?);
            }
            answer
        }
        CertifiedDefinitionKind::Identifier => analyzer
            .lookup_candidates_by_identifier(name)
            .into_iter()
            .collect(),
    };
    analyzer.current_query_read_completion().ok()?;
    Some(certified_definition_complete_answer_digest(&answer))
}

/// Digest the answer already consumed by a definition funnel. Callers must
/// publish this only when that funnel established a complete answer.
pub fn certified_definition_complete_answer_digest(answer: &[CodeUnit]) -> StableDigest {
    let mut hasher = CanonicalHasher::new(b"certified_definition_answer:v1");
    hasher.field("completion", b"complete");
    hasher.field(
        "answer",
        crate::analyzer::read_ledger::declaration_set_digest(answer.iter()).as_bytes(),
    );
    StableDigest::from_array(hasher.finish())
}

pub fn replay_lookup(
    head: &WorkspaceAnalyzer,
    kind: LookupKind,
    question: &LookupQuestion,
    limits: LookupReplayLimits,
    summaries: &dyn SummaryAnswers,
) -> Option<StableDigest> {
    let analyzer = head.analyzer();
    let scope = AnalyzerQueryScope::new(analyzer);
    let token = scope.token();
    match kind {
        LookupKind::RustDeclarationPlacements => {
            let index = analyzer
                .workspace_fact_indexes()
                .into_iter()
                .find(|index| index.fact_index_language() == Language::Rust)?;
            match question {
                LookupQuestion::File { rel_path } => {
                    let file = analyzed_file(analyzer, rel_path)?;
                    index.rust_declaration_placement_digest(&file)
                }
                LookupQuestion::Name {
                    language: Some(Language::Rust),
                    name,
                } => index.rust_named_declaration_placement_digest(name),
                _ => None,
            }
        }
        LookupKind::SelectedReceiverProof => {
            let LookupQuestion::SelectedReceiverProof(question) = question else {
                debug_assert!(false, "a selected receiver proof needs its typed question");
                return None;
            };
            let file = analyzed_file(analyzer, &question.source().rel_path)?;
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            head.selected_receiver_proof_read(&file, question, &cancellation)
                .ok()?
                .map(|answer| answer.canonical_digest())
        }
        LookupKind::StoredSemanticIrPublication => {
            let LookupQuestion::StoredSemanticIrPublication(q) = question else {
                debug_assert!(
                    false,
                    "a stored semantic IR read needs a publication question"
                );
                return None;
            };
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            stored_semantic_ir_publication_digest(
                head,
                q,
                limits.stored_semantic_ir_source_bytes,
                &cancellation,
            )
        }
        // #9737 M3: derivation replay must verify through the selected engine.
        LookupKind::Derivation(_) => None,
        // #9559 M3a: the head has no external-selection verifier yet.
        LookupKind::ExternalSelection => None,
        LookupKind::RustMacroInvocations => {
            let analyzer = head.analyzer();
            let store = head.store()?;
            let snapshots = analyzer.request_workspace_snapshots_for_reads()?;
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            store
                .rust_macro_invocations_answer(snapshots.as_ref(), question, &cancellation)
                .ok()
                .map(|answer| answer.digest)
        }
        LookupKind::RustBoundTraitImplInventory
        | LookupKind::RustTraitsImplementedByInventory
        | LookupKind::RustAliasBlobInventory
        | LookupKind::RustUnresolvedTraitImplInventory
        | LookupKind::RustModuleImportCandidateInventory
        | LookupKind::RustIdentifierOccurrenceInventory
        | LookupKind::RustCopyAbsence
        | LookupKind::RustDropInventory
        | LookupKind::RustDropSubject => crate::analyzer::languages::language_support_for_hook(
            Language::Rust,
            "replay_owned_lookup",
        )?
        .replay_owned_lookup(
            head,
            kind,
            question,
            limits.semantic.nested_entries,
            &OwnedLookupMemo::new(head.store()?.retention_budget()),
        ),
        LookupKind::StructuralNameInventory
        | LookupKind::StructuralRoleNameInventory
        | LookupKind::StructuralRecoveredInventory
        | LookupKind::StructuralUnreadItemInventory => {
            let workspace_before = analyzer.workspace_content_identity()?;
            let cancellation = analyzer.active_query_cancellation().unwrap_or_default();
            if cancellation.is_cancelled() {
                return None;
            }
            let (language, authority, name, role) = match (kind, question) {
                (
                    LookupKind::StructuralNameInventory,
                    LookupQuestion::StructuralName {
                        language,
                        name,
                        authority,
                    },
                ) => (*language, *authority, Some(name.as_ref()), None),
                (
                    LookupKind::StructuralRoleNameInventory,
                    LookupQuestion::StructuralRoleName {
                        language,
                        role,
                        name,
                        keyword,
                        authority,
                    },
                ) => (
                    *language,
                    *authority,
                    Some(name.as_ref()),
                    Some((*role, *keyword)),
                ),
                (
                    LookupKind::StructuralRecoveredInventory,
                    LookupQuestion::StructuralRecovered {
                        language,
                        authority,
                    },
                ) => (*language, *authority, None, None),
                (
                    LookupKind::StructuralUnreadItemInventory,
                    LookupQuestion::StructuralUnreadItem {
                        language,
                        authority,
                    },
                ) => (*language, *authority, None, None),
                _ => return None,
            };
            let provider = analyzer
                .structural_fact_providers()
                .into_iter()
                .find(|provider| provider.structural_language() == language)?;
            if !provider.structural_inventory_complete() {
                return None;
            }
            if provider.structural_selection_authority()? != authority {
                return None;
            }
            let before = provider.structural_content_identity()?;
            if kind == LookupKind::StructuralRecoveredInventory {
                // Recovered inventory: answer from the store's canonical
                // structural publications, never by acquiring the
                // whole-snapshot posting index this replay cannot afford
                // (#15246).
                let StructuralRecoveredInventoryOutcome::Complete(inventory) =
                    provider.structural_recovered_inventory(None, limits.structural, &cancellation)
                else {
                    return None;
                };
                if cancellation.is_cancelled()
                    || provider.structural_content_identity()? != before
                    || analyzer.workspace_content_identity()? != workspace_before
                {
                    return None;
                }
                return Some(inventory.digest);
            }
            let cache = provider.snapshot_structural_index_cache()?;
            let StructuralIndexAcquisition::Ready { index, .. } =
                cache.inner().acquire(provider, &cancellation)
            else {
                return None;
            };
            if index.content_identity() != before
                || provider.structural_content_identity()? != before
                || provider.structural_selection_authority()? != authority
            {
                return None;
            }
            let digest = if let Some((role, keyword)) = role {
                index.role_name_inventory(role, name?, keyword).0
            } else if kind == LookupKind::StructuralUnreadItemInventory {
                index.unread_item_inventory().0
            } else {
                index.exact_name_inventory(name?).0
            };
            if cancellation.is_cancelled()
                || provider.structural_content_identity()? != before
                || analyzer.workspace_content_identity()? != workspace_before
            {
                return None;
            }
            Some(digest)
        }
        LookupKind::ResolvedName => {
            use crate::analyzer::BoundedDefinitionLookup;
            let LookupQuestion::Name { language, name } = question else {
                unreachable!("a resolved-name lookup records a name question")
            };
            let lookup = crate::analyzer::AnalyzerDefinitionLookup::new(analyzer, Language::None);
            let definitions = match language {
                Some(language) => lookup.fqn_in_language(name, *language),
                None => lookup.fqn_in_any_language(name),
            };
            lookup
                .can_publish()
                .then(|| crate::analyzer::read_ledger::declaration_set_digest(&definitions))
        }
        LookupKind::CertifiedDefinitionAnswer => {
            certified_definition_answer_digest(analyzer, question)
        }
        LookupKind::Definitions
        | LookupKind::IdentifierCandidates
        | LookupKind::ShortNameCandidates => {
            let LookupQuestion::Name { language, name } = question else {
                unreachable!("a definitions lookup records a name question")
            };
            Some(match language {
                Some(language) => {
                    let indexes = analyzer.workspace_fact_indexes();
                    match indexes
                        .into_iter()
                        .find(|index| index.fact_index_language() == *language)
                    {
                        Some(index) => match kind {
                            // Replay scoped definition reads through the same
                            // delegate projection that `get_definitions_for_languages`
                            // recorded (for example, C++ relational declarations
                            // such as macro-composed fields that are not persisted
                            // on the inner fact index).
                            LookupKind::Definitions => {
                                crate::analyzer::read_ledger::declaration_set_digest(
                                    &analyzer.get_definitions_for_languages(&[*language], name),
                                )
                            }
                            LookupKind::IdentifierCandidates => {
                                index.identifier_candidate_answer_digest(name)
                            }
                            LookupKind::ShortNameCandidates => {
                                index.short_name_candidate_answer_digest(name)
                            }
                            _ => unreachable!("the match admits only name lookup kinds"),
                        },
                        // A workspace with no delegate for `language` answers
                        // any name lookup in that language with an empty set;
                        // if a later revision adds that language, its delegate
                        // and fact index appear and re-evaluate the digest.
                        None if !analyzer.languages().contains(language) => {
                            crate::analyzer::read_ledger::declaration_set_digest(&[])
                        }
                        None => return None,
                    }
                }
                None => match kind {
                    LookupKind::Definitions => {
                        crate::analyzer::read_ledger::declaration_set_digest(
                            &analyzer.get_definitions(name),
                        )
                    }
                    LookupKind::IdentifierCandidates => {
                        crate::analyzer::read_ledger::declaration_set_digest(
                            &analyzer.lookup_candidates_by_identifier(name),
                        )
                    }
                    LookupKind::ShortNameCandidates => {
                        crate::analyzer::read_ledger::declaration_set_digest(
                            &analyzer.lookup_candidates_by_short_name(name),
                        )
                    }
                    _ => unreachable!("the match admits only name lookup kinds"),
                },
            })
        }
        LookupKind::DeclarationFacts => Some(match replayed_declaration(analyzer, question) {
            Some(declaration) => analyzer
                .workspace_fact_indexes()
                .into_iter()
                .find(|index| index.fact_index_language() == declaration.source().language())?
                .declaration_facts_digest(&declaration),
            None => absent_declaration_facts_digest(),
        }),
        LookupKind::DeclarationCandidates => {
            let LookupQuestion::Declaration { rel_path, .. } = question else {
                unreachable!("declaration candidates require a declaration question")
            };
            let file = ProjectFile::new(analyzer.project().root(), Path::new(rel_path.as_ref()));
            let candidates = analyzer.declaration_candidates_for_question(&file, question)?;
            analyzer.current_query_read_completion().ok()?;
            Some(
                crate::analyzer::read_ledger::declaration_candidate_set_digest(
                    question,
                    &candidates,
                ),
            )
        }
        LookupKind::SignatureMetadata => Some(match replayed_declaration(analyzer, question) {
            Some(declaration) => analyzer
                .workspace_fact_indexes()
                .into_iter()
                .find(|index| index.fact_index_language() == declaration.source().language())?
                .signature_metadata_digest(&declaration),
            None => absent_signature_metadata_digest(),
        }),
        LookupKind::Callers => {
            let unit = replayed_declaration(analyzer, question)?;
            let result = CallRelationService::incoming_bounded(
                analyzer,
                token,
                &unit,
                limits.call_relations,
                None,
            );
            Some(crate::analyzer::usages::call_relations::call_relation_answer_digest(&result))
        }
        LookupKind::Callees => {
            let unit = replayed_declaration(analyzer, question)?;
            Some(
                CallRelationService::outgoing_with_identity(
                    analyzer,
                    token,
                    &unit,
                    limits.call_relations,
                    None,
                )
                .1,
            )
        }
        LookupKind::Usages => {
            let unit = replayed_declaration(analyzer, question)?;
            let result = UsageFinder::new()
                .with_cancellation(analyzer.active_query_cancellation().unwrap_or_default())
                .query(
                    analyzer,
                    std::slice::from_ref(&unit),
                    limits.max_usage_files,
                    limits.max_usages,
                );
            crate::analyzer::usages::reusable_usage_answer_digest(&result, &unit)
        }
        LookupKind::ReferenceCandidates => {
            let unit = replayed_declaration(analyzer, question)?;
            let result =
                crate::analyzer::structural::reference_edges::inverse_edges_for_declaration(
                    analyzer, &unit, None,
                );
            Some(crate::analyzer::structural::reference_edges::inverse_edge_answer_digest(&result))
        }
        LookupKind::Descendants => {
            let unit = replayed_declaration(analyzer, question)?;
            let cancellation = CancellationToken::default();
            match head {
                WorkspaceAnalyzer::Multi(workspace) => workspace
                    .descendants_lookup_digest(&unit, &cancellation)
                    .ok()?,
                WorkspaceAnalyzer::Empty(_) => None,
            }
        }
        LookupKind::Importers => {
            let file = replayed_file(analyzer, question)?;
            let provider = analyzer.import_analysis_provider()?;
            let probe = crate::analyzer::common::QueryCacheFill::new(analyzer);
            let targets = HashSet::from_iter([file.clone()]);
            let (mut answers, complete) =
                provider.referencing_files_of_targets(&targets, &CancellationToken::default());
            if !complete || !probe.is_replay_deterministic() {
                return None;
            }
            Some(crate::analyzer::read_ledger::importer_answer_digest(
                &answers.remove(&file)?,
            ))
        }
        LookupKind::ExtraPossibleImporters => {
            let file = replayed_file(analyzer, question)?;
            let provider = analyzer.import_analysis_provider()?;
            let probe = crate::analyzer::common::QueryCacheFill::new(analyzer);
            let extras = provider.extra_possible_referencing_files_of(&file);
            if !probe.is_read_complete() {
                return None;
            }
            Some(crate::analyzer::read_ledger::importer_answer_digest(
                &extras,
            ))
        }
        LookupKind::Dispatch | LookupKind::ProcedureDispatch => {
            replay_dispatch(head, kind, question, limits)
        }
        LookupKind::ArgumentClasses | LookupKind::ConditionalDispatch => {
            replay_argument_receiver_question(head, kind, question, limits)
        }
        // The repository is not this crate's, so the answer comes from the
        // caller that holds the head's, through the same lookup the recording
        // was announced from.
        LookupKind::WorkspaceFact => {
            let LookupQuestion::WorkspaceFact {
                family,
                language,
                subject,
            } = question
            else {
                unreachable!("a workspace-fact lookup records a workspace-fact question");
            };
            answer_workspace_fact(head, summaries, *family, *language, subject, limits)
        }
        LookupKind::ProcedureSummary => {
            let LookupQuestion::Summary { identity } = question else {
                debug_assert!(
                    false,
                    "a procedure-summary lookup recorded a {} question: {question:?}",
                    question.stable_label()
                );
                return None;
            };
            summaries.summary_content(*identity)
        }
    }
}

/// The head's answer to one `WorkspaceFact` question.
///
/// Each family is answered by the code that owns its authority. The
/// field-slot index belongs to the flow crate, which this crate cannot name,
/// so its families go to the caller-supplied answers. A family whose authority
/// is computed in this crate gets an arm here. Every other family belongs to
/// a language adapter and is answered by that language's registered support.
/// `None` means unanswerable, which invalidates the recorded key.
pub(crate) fn selected_dependency_evidence_digest(
    store: &crate::analyzer::store::AnalyzerStore,
    snapshots: &crate::analyzer::store::WorkspaceSnapshots,
    language: Language,
    subject: &FactSubject,
) -> Option<StableDigest> {
    if !matches!(subject, FactSubject::Whole)
        || !crate::analyzer::derivation_host::read_frame::permits_snapshot_only_replay()
    {
        return None;
    }
    store
        .selected_dependency_evidence_digest(
            snapshots,
            language,
            &super::workspace_authority::QueryEvidenceReadRecorder,
        )
        .ok()?
}

fn answer_workspace_fact(
    head: &WorkspaceAnalyzer,
    summaries: &dyn SummaryAnswers,
    family: WorkspaceFactFamily,
    language: Language,
    subject: &FactSubject,
    limits: LookupReplayLimits,
) -> Option<StableDigest> {
    let analyzer = head.analyzer();
    match family {
        WorkspaceFactFamily::DependencyDiscoveryEvidence
        | WorkspaceFactFamily::UnitDependencyDiscoveryEvidence => {
            if !matches!(subject, FactSubject::Whole) {
                return None;
            }
            let sampled =
                crate::analyzer::i_analyzer::peek_dependency_discovery_evidence(analyzer, language);
            Some(crate::analyzer::semantic_model::dependency_boundary_digest(
                sampled.as_deref(),
            ))
        }
        WorkspaceFactFamily::SelectedSourceMembership => {
            let FactSubject::File { rel_path } = subject else {
                return None;
            };
            super::languages::selected_source_membership_support(language)?
                .replay(analyzer, rel_path)
        }
        WorkspaceFactFamily::SelectedDependencyEvidence
            if matches!(subject, FactSubject::Whole) =>
        {
            let snapshots = analyzer.request_workspace_snapshots_for_reads()?;
            selected_dependency_evidence_digest(
                head.store()?.as_ref(),
                &snapshots,
                language,
                subject,
            )
        }
        WorkspaceFactFamily::WorkspaceFileListing | WorkspaceFactFamily::WorkspaceFileInventory => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            let answers =
                super::workspace_authority::workspace_file_set_answers(analyzer.project()).ok()?;
            Some(if family == WorkspaceFactFamily::WorkspaceFileListing {
                answers.listing
            } else {
                answers.inventory
            })
        }
        WorkspaceFactFamily::SelectedLanguageFileInventory => {
            if !matches!(subject, FactSubject::Whole) {
                return None;
            }
            super::workspace_authority::selected_language_file_inventory_answer(analyzer, language)
        }
        WorkspaceFactFamily::WorkspaceConfigurationOmissions => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            let project = analyzer.project();
            let (_, omissions, _) = project.all_files_with_omissions().ok()?.into_parts();
            Some(StableDigest::from_array(
                brokk_bifrost_core::analyzer::project_reads::workspace_omission_digest(
                    project.configuration_listing_omissions_complete(),
                    &omissions,
                ),
            ))
        }
        WorkspaceFactFamily::WorkspaceOmissionCertification => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            Some(StableDigest::from_array(
                brokk_bifrost_core::analyzer::project_reads::workspace_omission_certification_digest(
                    analyzer.project().configuration_listing_omissions_complete(),
                ),
            ))
        }
        WorkspaceFactFamily::WorkspaceAnalyzerLanguages => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            Some(
                super::workspace_authority::workspace_analyzer_languages_answer(analyzer.project()),
            )
        }
        WorkspaceFactFamily::WorkspaceIgnoreRules => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            super::workspace_authority::workspace_ignore_rules_answer(analyzer.project()).ok()
        }
        WorkspaceFactFamily::WorkspacePathKind => {
            if language != Language::None {
                return None;
            }
            let FactSubject::File { rel_path } = subject else {
                return None;
            };
            // An indeterminate observation has no digest and so no answer.
            super::workspace_authority::workspace_path_kind_answer(analyzer.project(), rel_path)
        }
        WorkspaceFactFamily::WorkspaceDirectory => {
            if language != Language::None {
                return None;
            }
            let FactSubject::File { rel_path } = subject else {
                return None;
            };
            // A refused or indeterminate directory observation has no digest.
            super::workspace_authority::workspace_directory_answer(analyzer.project(), rel_path)
        }
        // A legacy decode-only family: unsaved-buffer overlays no longer
        // exist, so a recorded answer names no reusable authority.
        WorkspaceFactFamily::WorkspaceOverlayMembership => None,
        // The one typed metadata question: re-resolve it through the build
        // authority the key names and compare the answer digest.
        WorkspaceFactFamily::WorkspaceMetadata => {
            let FactSubject::File { rel_path } = subject else {
                return None;
            };
            super::workspace_authority::metadata_path_digest(analyzer, language, rel_path)
        }
        WorkspaceFactFamily::RustMemberAncestorPlacement => {
            if language != Language::Rust {
                return None;
            }
            let (owner, identifier) = match subject {
                FactSubject::NamedMember { owner, member } => {
                    (owner.as_ref(), Some(member.as_ref()))
                }
                FactSubject::Named { name } => (name.as_ref(), None),
                _ => return None,
            };
            analyzer
                .workspace_fact_indexes()
                .into_iter()
                .find(|index| index.fact_index_language() == language)?
                .rust_member_ancestor_placement_digest(owner, identifier)
        }
        WorkspaceFactFamily::PathSyntheticModules => {
            let index = analyzer
                .workspace_fact_indexes()
                .into_iter()
                .find(|index| index.fact_index_language() == language)?;
            match subject {
                FactSubject::Whole => index.path_synthetic_modules_answer_digest(),
                FactSubject::File { rel_path } => {
                    let file = analyzed_file(analyzer, rel_path)?;
                    index.path_synthetic_module_answer_digest(&file)
                }
                _ => None,
            }
        }
        WorkspaceFactFamily::FieldSlots => summaries.workspace_fact(family, language, subject),
        WorkspaceFactFamily::JvmSelectedRootPresence => {
            if language != Language::None || !matches!(subject, FactSubject::Named { .. }) {
                return None;
            }
            crate::analyzer::languages::language_support(Language::Java)?
                .workspace_fact_answer(analyzer, family, language, subject)
        }
        // The unresolved-coordinate set of the JVM external index. It names no
        // workspace file: a jar that appears or disappears under a repository
        // root changes it with no workspace edit.
        WorkspaceFactFamily::JvmExternalGaps => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            crate::analyzer::languages::language_support(Language::Java)?
                .workspace_fact_answer(analyzer, family, language, subject)
        }
        // The visible JVM dependency inputs: a function of the head's listing
        // and the configured roots, answered by the same code that recorded it.
        WorkspaceFactFamily::JvmDependencyInputs => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            crate::analyzer::languages::language_support(Language::Java)?
                .workspace_fact_answer(analyzer, family, language, subject)
        }
        // The jars the JVM external index decodes and the scan that found them,
        // answered by the discovery pass that recorded the fact.
        WorkspaceFactFamily::CSharpDependencyInputs | WorkspaceFactFamily::CSharpArtifactInputs => {
            if language != Language::CSharp || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            crate::analyzer::languages::language_support(Language::CSharp)?
                .workspace_fact_answer(analyzer, family, language, subject)
        }
        WorkspaceFactFamily::JvmArtifactInputs => {
            if language != Language::None || !matches!(subject, FactSubject::Whole) {
                return None;
            }
            crate::analyzer::languages::language_support(Language::Java)?
                .workspace_fact_answer(analyzer, family, language, subject)
        }
        WorkspaceFactFamily::RuntimeRootWriteFootprint => {
            let FactSubject::File { rel_path } = subject else {
                return None;
            };
            let file = ProjectFile::new(
                analyzer.project().root().to_path_buf(),
                Path::new(rel_path.as_ref()),
            );
            // This authority scans project source snapshots, not declaration
            // indexes. The current module must still belong to that source set.
            if file.language() != language
                || !crate::analyzer::i_analyzer::selected_language_inventory_for_verification(
                    analyzer, language,
                )?
                .0
                .contains(&file)
            {
                return None;
            }
            crate::analyzer::semantic::workspace_oracle::runtime_values::runtime_footprint_answer(
                head,
                &file,
                limits.semantic,
            )
        }
        WorkspaceFactFamily::JsTsExternalModuleMemberMutation => {
            if !matches!(language, Language::JavaScript | Language::TypeScript) {
                return None;
            }
            let FactSubject::NamedMember { owner, member } = subject else {
                return None;
            };
            crate::analyzer::semantic::workspace_oracle::dispatch::js_ts_module_member_mutation_answer(analyzer, owner, member)
        }
        _ => crate::analyzer::languages::language_support(language)?
            .workspace_fact_answer(analyzer, family, language, subject),
    }
}

/// The head's declaration for a declaration question.
///
/// Resolved through the head's own declaration lookup for the file the
/// question names, never by re-parsing or by matching text: the question is a
/// workspace-relative path and declaration identity, and the analyzer is the only
/// thing that knows which declarations a file has.
///
/// Declarations still sharing all these fields (for example equal signatures in
/// two Rust impls) use the first source location. A different recorded answer
/// still disagrees and safely recomputes rather than granting reuse.
fn replayed_declaration(analyzer: &dyn IAnalyzer, question: &LookupQuestion) -> Option<CodeUnit> {
    let LookupQuestion::Declaration {
        rel_path,
        fq_name,
        kind,
        signature,
    } = question
    else {
        debug_assert!(
            false,
            "a declaration-shaped lookup recorded a {} question: {question:?}",
            question.stable_label()
        );
        return None;
    };
    let file = analyzed_file(analyzer, rel_path)?;
    analyzer
        .get_declarations(&file)
        .into_iter()
        .filter(|unit| {
            unit.fq_name() == **fq_name
                && unit.kind() == *kind
                && unit.signature() == signature.as_deref()
        })
        .min_by(|left, right| {
            let first_byte = |unit: &CodeUnit| {
                analyzer
                    .ranges(unit)
                    .iter()
                    .map(|range| range.start_byte)
                    .min()
                    .unwrap_or(usize::MAX)
            };
            first_byte(left).cmp(&first_byte(right))
        })
}

/// The head's file for a file question.
fn replayed_file(analyzer: &dyn IAnalyzer, question: &LookupQuestion) -> Option<ProjectFile> {
    let LookupQuestion::File { rel_path } = question else {
        debug_assert!(
            false,
            "a file-shaped lookup recorded a {} question: {question:?}",
            question.stable_label()
        );
        return None;
    };
    analyzed_file(analyzer, rel_path)
}

/// The head's `ProjectFile` for one workspace-relative path, when the head
/// analyzed it.
///
/// A path that left the analyzed set has no answer to give, which is a change
/// and not an error.
pub(crate) fn stored_semantic_ir_publication_digest(
    head: &WorkspaceAnalyzer,
    q: &StoredSemanticIrPublicationQuestion,
    max_source_bytes: usize,
    cancellation: &CancellationToken,
) -> Option<StableDigest> {
    let file = analyzed_file(head.analyzer(), &q.rel_path)?;
    let StoredSemanticIrRead::Observed(observation) = head
        .stored_semantic_ir_publication_read(&file, q.subject, Some(max_source_bytes), cancellation)
        .ok()?
    else {
        return None;
    };
    let selection = &observation.selection;
    if StoredSemanticIrPublicationQuestion::new(
        selection.rel_path.clone(),
        selection.storage_language.clone(),
        q.subject,
        selection.variant,
    ) != *q
    {
        return None;
    }
    let answer = classify(&observation, q.subject);
    match &answer {
        StoredSemanticIrPublicationAnswer::Present { .. } => {}
        StoredSemanticIrPublicationAnswer::NoHead
        | StoredSemanticIrPublicationAnswer::StaleEpoch => {
            if observation.source_content != Some(q.subject) {
                return None;
            }
        }
        StoredSemanticIrPublicationAnswer::ContentMismatch => return None,
    }
    Some(answer.canonical_digest())
}

pub(crate) fn rust_declaration_placement_digest(
    analyzer: &dyn IAnalyzer,
    question: &LookupQuestion,
) -> Option<StableDigest> {
    let index = analyzer
        .workspace_fact_indexes()
        .into_iter()
        .find(|index| index.fact_index_language() == Language::Rust)?;
    match question {
        LookupQuestion::File { rel_path } => {
            let file = analyzed_file(analyzer, rel_path)?;
            index.rust_declaration_placement_digest(&file)
        }
        LookupQuestion::Name {
            language: Some(Language::Rust),
            name,
        } => index.rust_named_declaration_placement_digest(name),
        _ => None,
    }
}

pub(crate) fn name_candidate_lookup_digest(
    analyzer: &dyn IAnalyzer,
    kind: LookupKind,
    question: &LookupQuestion,
) -> Option<StableDigest> {
    let LookupQuestion::Name { language, name } = question else {
        return None;
    };
    Some(match language {
        Some(language) => match analyzer
            .workspace_fact_indexes()
            .into_iter()
            .find(|index| index.fact_index_language() == *language)
        {
            Some(index) => match kind {
                LookupKind::Definitions => index.definition_answer_digest(name),
                LookupKind::IdentifierCandidates => index.identifier_candidate_answer_digest(name),
                LookupKind::ShortNameCandidates => index.short_name_candidate_answer_digest(name),
                _ => return None,
            },
            None if !analyzer.languages().contains(language) => {
                crate::analyzer::read_ledger::declaration_set_digest(&[])
            }
            None => return None,
        },
        None => match kind {
            LookupKind::Definitions => crate::analyzer::read_ledger::declaration_set_digest(
                &analyzer.get_definitions(name),
            ),
            LookupKind::IdentifierCandidates => {
                crate::analyzer::read_ledger::declaration_set_digest(
                    &analyzer.lookup_candidates_by_identifier(name),
                )
            }
            LookupKind::ShortNameCandidates => {
                crate::analyzer::read_ledger::declaration_set_digest(
                    &analyzer.lookup_candidates_by_short_name(name),
                )
            }
            _ => return None,
        },
    })
}

fn analyzed_file(analyzer: &dyn IAnalyzer, rel_path: &str) -> Option<ProjectFile> {
    let file = ProjectFile::new(analyzer.project().root().to_path_buf(), Path::new(rel_path));
    analyzer.is_analyzed(&file).then_some(file)
}

/// Replay one dispatch question through the address domain its kind names.
fn replay_dispatch(
    head: &WorkspaceAnalyzer,
    kind: LookupKind,
    question: &LookupQuestion,
    limits: LookupReplayLimits,
) -> Option<StableDigest> {
    if !matches!(
        (kind, question),
        (
            LookupKind::Dispatch | LookupKind::ProcedureDispatch,
            LookupQuestion::CallSite { .. }
        )
    ) {
        debug_assert!(false, "a dispatch read needs a ranked call question");
        return None;
    }
    replay_procedure_dispatch(head, question, limits)
}

fn replay_procedure_dispatch(
    head: &WorkspaceAnalyzer,
    question: &LookupQuestion,
    limits: LookupReplayLimits,
) -> Option<StableDigest> {
    let mut budget = SemanticBudget::new(limits.semantic).ok()?;
    let cancellation = CancellationToken::default();
    replay_procedure_dispatch_with_request(
        head,
        question,
        &head.semantic_oracle_provider(),
        &mut SemanticRequest::new(&mut budget, &cancellation),
    )
}

/// Replay one exact procedure-local dispatch read against `head` while
/// charging the caller's semantic request.
///
/// Class-set summary acquisition uses this before pruning a procedure's
/// descendants. Only the replayable procedure-dispatch shape is accepted;
/// an unnameable question, changed answer, cancellation, or exhausted budget
/// all return `false`, so the caller keeps the ordinary discovery path.
pub fn verify_procedure_dispatch_read(
    head: &WorkspaceAnalyzer,
    oracle: &WorkspaceSemanticOracle<'_>,
    key: &ReadKey,
    request: &mut SemanticRequest<'_>,
) -> bool {
    let ReadKey::Lookup {
        kind: LookupKind::ProcedureDispatch,
        question,
        digest,
    } = key
    else {
        return false;
    };
    replay_procedure_dispatch_with_request(head, question, oracle, request)
        .is_some_and(|replayed| replayed == *digest)
}

/// A resource interruption while resolving the structured address of a
/// procedure-dispatch read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcedureDispatchReadCallError {
    Cancelled,
}

/// Resolve a procedure-dispatch read to the one live call it names.
///
/// This is the structured addressing half of dispatch replay. It deliberately
/// accepts an already materialized procedure, so a caller that also needs the
/// live dispatch result can invoke its cached provider exactly once and retain
/// that outcome for coverage and boundary reconstruction. Whole-artifact
/// content is not an equality input: stable procedure lineage and call rank
/// admit an unchanged procedure after an unrelated sibling edit.
pub fn procedure_dispatch_read_call(
    procedure: &ProcedureHandle,
    key: &ReadKey,
    request: &mut SemanticRequest<'_>,
) -> Result<Option<(CallSiteHandle, StableDigest)>, ProcedureDispatchReadCallError> {
    let ReadKey::Lookup {
        kind: LookupKind::ProcedureDispatch,
        question:
            LookupQuestion::CallSite {
                rel_path,
                procedure: expected_procedure,
                site: expected_site,
            },
        digest,
    } = key
    else {
        return Ok(None);
    };
    if procedure.artifact().key().path().as_str() != rel_path.as_ref()
        || procedure
            .artifact()
            .key()
            .procedure_lineage_fingerprint(procedure.semantics().locator().declaration())
            != *expected_procedure
    {
        return Ok(None);
    }
    procedure_dispatch_call_at_relative_site(procedure, expected_site, request)
        .map(|call| call.map(|call| (call, *digest)))
}

fn replay_procedure_dispatch_with_request(
    head: &WorkspaceAnalyzer,
    question: &LookupQuestion,
    oracle: &WorkspaceSemanticOracle<'_>,
    request: &mut SemanticRequest<'_>,
) -> Option<StableDigest> {
    let LookupQuestion::CallSite {
        rel_path,
        procedure,
        site,
    } = question
    else {
        unreachable!("replay_procedure_dispatch is called only for a procedure call-site question")
    };
    let call = replayed_procedure_call(head, rel_path, procedure, site, request)?;
    let outcome = oracle.resolve_call(&call, request).ok()?;
    Some(
        crate::analyzer::semantic::workspace_oracle::one_call_dispatch_answer_digest(
            &call, &outcome,
        ),
    )
}

/// Replay one #12968 argument-receiver read: the argument classes of an
/// entering call, or a call's dispatch under a receiver hypothesis.
fn replay_argument_receiver_question(
    head: &WorkspaceAnalyzer,
    kind: LookupKind,
    question: &LookupQuestion,
    limits: LookupReplayLimits,
) -> Option<StableDigest> {
    let mut budget = SemanticBudget::new(limits.semantic).ok()?;
    let cancellation = CancellationToken::default();
    let request = &mut SemanticRequest::new(&mut budget, &cancellation);
    let oracle = head.semantic_oracle_provider();
    match (kind, question) {
        (
            LookupKind::ArgumentClasses,
            LookupQuestion::CallSite {
                rel_path,
                procedure,
                site,
            },
        ) => {
            let call = replayed_procedure_call(head, rel_path, procedure, site, request)?;
            let outcome = oracle.argument_classes(&call, request).ok()?;
            Some(
                crate::analyzer::semantic::workspace_oracle::argument_classes_answer_digest(
                    &outcome,
                ),
            )
        }
        (
            LookupKind::ConditionalDispatch,
            LookupQuestion::ReceiverCallSite {
                rel_path,
                procedure,
                site,
                receiver_class,
            },
        ) => {
            let call = replayed_procedure_call(head, rel_path, procedure, site, request)?;
            let outcome = oracle
                .resolve_call_with_receiver_class(&call, receiver_class, request)
                .ok()?;
            Some(
                crate::analyzer::semantic::workspace_oracle::one_call_dispatch_answer_digest(
                    &call, &outcome,
                ),
            )
        }
        _ => {
            debug_assert!(false, "an argument-receiver read needs its call question");
            None
        }
    }
}

/// The one live call a stable procedure lineage and source rank name on
/// `head`, or `None` when the procedure is gone, ambiguous or the rank is out
/// of range.
fn replayed_procedure_call(
    head: &WorkspaceAnalyzer,
    rel_path: &str,
    expected_procedure: &StableDigest,
    expected_site: &crate::analyzer::read_ledger::CallSiteLocator,
    request: &mut SemanticRequest<'_>,
) -> Option<CallSiteHandle> {
    let file = analyzed_file(head.analyzer(), rel_path)?;
    let materialized = head
        .materialize_program_semantics(&file, request)
        .ok()?
        .available_value()?
        .clone();
    let mut matched_procedure = None;
    for procedure in materialized.procedures() {
        if request.cancellation.is_cancelled() {
            return None;
        }
        request.budget.charge_work(SemanticWork {
            procedures: 1,
            ..SemanticWork::default()
        });
        let lineage = materialized
            .key()
            .procedure_lineage_fingerprint(procedure.locator().declaration());
        if lineage != *expected_procedure {
            continue;
        }
        let candidate = materialized.procedure_handle(procedure.id())?;
        if matched_procedure.replace(candidate).is_some() {
            return None;
        }
    }
    let procedure = matched_procedure?;
    match procedure_dispatch_call_at_relative_site(&procedure, expected_site, request) {
        Ok(Some(call)) => Some(call),
        Ok(None) | Err(_) => None,
    }
}

fn procedure_dispatch_call_at_relative_site(
    procedure: &ProcedureHandle,
    expected_site: &crate::analyzer::read_ledger::CallSiteLocator,
    request: &mut SemanticRequest<'_>,
) -> Result<Option<CallSiteHandle>, ProcedureDispatchReadCallError> {
    if request.cancellation.is_cancelled() {
        return Err(ProcedureDispatchReadCallError::Cancelled);
    }
    let calls =
        crate::analyzer::semantic::workspace_oracle::source::source_ordered_calls(procedure);
    request.budget.charge_work(SemanticWork {
        call_sites: calls.len(),
        source_mappings: calls.len(),
        ..SemanticWork::default()
    });
    Ok(calls
        .get(expected_site.ordinal)
        .and_then(|call| procedure.call_site_handle(call.id)))
}

/// The engine's analysis epoch: every grammar and query epoch it could derive
/// a fact under.
///
/// The base epoch fingerprints the store salt, grammar ABI and node tables,
/// bundled queries and admission policy for each language. Configured Source
/// producer selectors additionally enter the adapter's canonical Source epoch
/// and workspace content identity; this engine-wide fold does not publish
/// Source facts or replace those configured identities. Policy lowering also
/// folds the language adapter fingerprints.
///
/// Folded over every language the grammar registry serves, not over the
/// languages one workspace happens to hold: this is the third non-source input
/// a unit key carries, beside the configuration fingerprint and the active
/// model set hash, and all three describe the engine that would answer rather
/// than the content it would answer about. A workspace that gains its first
/// file of a new language has changed its content, which its content
/// identities already say; it has not changed the engine.
///
/// A unit published by one engine and looked up by another must not verify.
/// This digest is what says so, because every persisted fact such a unit read
/// was derived under these epochs.
pub fn analysis_epoch_digest() -> StableDigest {
    analysis_epoch_digest_with_authority(crate::analyzer::languages::graph_authority_digest())
}

/// [`analysis_epoch_digest`] with the graph authority supplied.
///
/// The seam exists so a test can ask what the same grammars would produce
/// under a different routing, which is the only way to observe that the epoch
/// is sensitive to a flip without owning a second engine.
#[doc(hidden)]
pub fn analysis_epoch_digest_with_authority(graph_authority: StableDigest) -> StableDigest {
    let mut hasher = CanonicalHasher::new(ANALYSIS_EPOCH_DOMAIN);
    // `Language::ALL` is sorted by declaration and the fold is order-sensitive,
    // so the entry order is fixed by that constant rather than by any caller.
    for language in Language::ALL {
        // A language the registry serves no parser for -- `Language::None` --
        // derives no fact, so it has no epoch to fold.
        let Some(parser) = crate::analyzer::parser_language_for(language) else {
            continue;
        };
        hasher.field(
            language.config_label(),
            crate::analyzer::store::epoch::epoch_for(language, &parser).as_bytes(),
        );
        if matches!(
            language,
            Language::JavaScript | Language::TypeScript | Language::Python
        ) {
            hasher.field(
                "module_member_mutation_producer",
                brokk_bifrost_resolution_api::backend::store_backend()
                    .module_member_mutation_producer_epoch()
                    .as_bytes(),
            );
        }
    }
    // The fourth engine input beside the grammars, the configuration
    // fingerprint and the model set: which implementation answers each
    // language's reference, call and graph questions. A unit recorded against
    // the legacy Rust resolver read answers this engine no longer derives, and
    // without this field the two engines' epochs are equal.
    hasher.field("graph_authority", graph_authority.as_bytes());
    StableDigest::from_array(hasher.finish())
}

/// Domain for [`analysis_epoch_digest`].
// Native Kotlin points change persisted policy consumers while graph authority
// stays incumbent. Do not reuse policy units derived from old point answers.
const ANALYSIS_EPOCH_DOMAIN: &[u8] = b"bifrost-policy-unit:analysis-epoch:v3";

/// The non-source inputs of the head evaluation, as the caller holds them.
///
/// A read set records what the base saw of each of these; verification is
/// equality against what the head publishes. They are supplied rather than
/// read here because the caller is the only thing that knows which policy is
/// being verified and which model activation the run pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadInputs {
    /// The head's active model set hash, digested as the ledger digests it.
    pub models: StableDigest,
    /// The semantic hash of the policy being verified.
    pub policy_semantic_hash: StableDigest,
    /// The digest of that policy's source text.
    pub policy_source: StableDigest,
    /// The head analyzer's configuration fingerprint.
    pub configuration: StableDigest,
    /// The head's engine epoch digest.
    pub epoch: StableDigest,
}

/// Whether a recorded read set still holds on the head workspace.
///
/// `Changed` names the key that failed as well as the reason, because a reason
/// alone cannot be acted on: the verdict identifies which input changed or
/// could not be verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadVerdict {
    Unchanged,
    /// Boxed because the reason and the key together are two hundred bytes,
    /// and the answer this returns is `Unchanged` for every key of every unit
    /// that is reused -- which is the case the whole plan exists to make cheap.
    Changed(Box<ChangedRead>),
}

/// Which recorded read changed or could not be verified, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedRead {
    pub reason: InvalidationReason,
    pub key: ReadKey,
}

impl ReadVerdict {
    pub const fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }

    /// The read that changed or could not be verified, when any did.
    pub fn changed(&self) -> Option<&ChangedRead> {
        match self {
            Self::Unchanged => None,
            Self::Changed(changed) => Some(changed),
        }
    }
}

/// How many source bytes one artifact-currency check may read.
///
/// The check exists to avoid materializing: it derives the file's current
/// artifact identity from its source. Bounding it would turn "I could not
/// afford to look" into "the artifact moved", which is a widening the caller
/// cannot tell from a real change, so it is deliberately unbounded and the
/// caller's own verification budget decides how many units to verify.
pub(crate) const ARTIFACT_CURRENCY_SOURCE_BYTES: usize = usize::MAX;

/// Whether every key in `keys` still denotes the same content on `head`.
///
/// The first key that moved wins: a unit is reused only when every one of its
/// reads holds, so the remaining keys cannot change the answer and paying for
/// them would be verification work with no verdict to show for it.
///
/// The artifact every reason names is the unit itself, identified by the
/// digest of the read set being verified. That identity is checkout-
/// independent because every read key is, so the same unit verified against
/// two head workspaces reports the same artifact.
pub fn verify_read_set(
    head: &WorkspaceAnalyzer,
    changed: &ChangedFacts,
    inputs: &HeadInputs,
    keys: &[ReadKey],
    limits: LookupReplayLimits,
    summaries: &dyn SummaryAnswers,
    memo: &mut LookupMemo,
) -> ReadVerdict {
    let unit = DerivedArtifactId::new(
        DerivedArtifactKind::PolicyEvaluationUnit,
        crate::analyzer::read_ledger::read_set_digest(keys).digest(),
    );
    verify_read_set_for_artifact(unit, head, changed, inputs, keys, limits, summaries, memo)
}

/// Whether replaying `question` counts against the memo's `max_replays`
/// (`max_scanned_files`) budget, which bounds the source files one
/// verification pass may open. Rust declaration placements read
/// materialized store metadata and dependency discovery reads evidence the
/// analyzer already retains; neither opens a source file, and the memo
/// keeps each answer it obtains for the rest of the pass.
fn replay_charges_scan_budget(kind: LookupKind, question: &LookupQuestion) -> bool {
    !matches!(
        (kind, question),
        (LookupKind::RustDeclarationPlacements, _)
            | (
                LookupKind::WorkspaceFact,
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::DependencyDiscoveryEvidence
                        | WorkspaceFactFamily::UnitDependencyDiscoveryEvidence,
                    ..
                },
            )
    )
}

/// Profiling only (`lookups.replayed.<kind>`): one recorded lookup was
/// executed again at head because no memo held its answer.
fn count_lookup_replay(kind: LookupKind) {
    brokk_bifrost_core::profiling::profile_count_labeled(
        "lookups.replayed",
        kind.stable_label(),
        1,
    );
}

/// [`verify_read_set`] for a derived product that already has its own exact
/// identity.
///
/// The supplied `artifact` is used only in the resulting retention or
/// invalidation evidence; read replay is otherwise identical. Policy units use
/// [`verify_read_set`] to preserve their historical read-set-derived identity,
/// while procedure summaries and other persisted products can name the cache
/// artifact their callers actually hold.
#[allow(clippy::too_many_arguments)]
pub fn verify_read_set_for_artifact(
    artifact: DerivedArtifactId,
    head: &WorkspaceAnalyzer,
    changed: &ChangedFacts,
    inputs: &HeadInputs,
    keys: &[ReadKey],
    limits: LookupReplayLimits,
    summaries: &dyn SummaryAnswers,
    memo: &mut LookupMemo,
) -> ReadVerdict {
    // Isolate the entire verification pass, including fingerprint-only keys.
    // Query setup observes stored head failures and live cancellation without
    // attributing either probe-local evidence to the caller's computation.
    let (verdict, admissible) = with_quiet_read_verification(head.analyzer(), || {
        for key in keys {
            // Stop at the first key started after cancellation; the token is
            // sampled inside the quiet scope, so only probe-local evidence
            // observes it. `None` reports the stop to the code below.
            if head
                .analyzer()
                .active_query_cancellation()
                .is_some_and(|token| token.is_cancelled())
            {
                return None;
            }
            match verify_read_key(
                artifact, head, changed, inputs, key, limits, summaries, memo,
            ) {
                KeyVerdict::Unchanged => {}
                KeyVerdict::Changed(reason) | KeyVerdict::MissingEvidence(reason) => {
                    return Some(ReadVerdict::Changed(Box::new(ChangedRead {
                        reason,
                        key: key.clone(),
                    })));
                }
            }
        }
        Some(ReadVerdict::Unchanged)
    });
    let stopped = verdict.is_none();
    let verdict = verdict.unwrap_or(ReadVerdict::Unchanged);
    // Missing reverse-dependency or content-identity evidence already refuses
    // more widely than an unavailable verification: it tells policy reuse to
    // give up slicing and evaluate the whole policy. Keep it even when the
    // scope is inadmissible.
    if let ReadVerdict::Changed(changed) = &verdict
        && matches!(
            changed.reason,
            InvalidationReason::ReverseDependencyEvidenceMissing { .. }
                | InvalidationReason::ContentIdentityEvidenceMissing { .. }
        )
    {
        return verdict;
    }
    if stopped || !admissible {
        let key = match &verdict {
            ReadVerdict::Changed(changed) => Some(&changed.key),
            ReadVerdict::Unchanged => keys.last(),
        };
        if let Some(key) = key {
            return ReadVerdict::Changed(Box::new(ChangedRead {
                reason: InvalidationReason::VerificationUnavailable {
                    artifact,
                    dependency: key.canonical_digest(),
                },
                key: key.clone(),
            }));
        }
    }
    verdict
}

/// How the head relates to the base tree a recorded selection read describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseView {
    /// The head holds exactly the base tree's content, so its authority speaks
    /// for the base on every question.
    HeadIsBase,
    /// The head can differ from the base tree. Its authority speaks for the
    /// base only on questions that content cannot change.
    HeadMayDiffer,
}

/// The class of one recorded selection read, or `None` when it is not a
/// selection-authority lookup.
fn selection_class_of(
    head: &WorkspaceAnalyzer,
    key: &ReadKey,
) -> Option<brokk_bifrost_core::analyzer::reuse_verdict::SelectionClass> {
    use brokk_bifrost_core::analyzer::reuse_verdict::SelectionClass;
    match key {
        ReadKey::Lookup {
            kind: LookupKind::ExternalSelection,
            question: LookupQuestion::ExternalSelection { question_digest },
            ..
        } => Some(
            brokk_bifrost_core::analyzer::external_selection::questions(
                &head.analyzer().external_selection_authorities(),
            )
            .iter()
            .find(|question| question.digest == *question_digest)
            .map_or(SelectionClass::TreeDependent, |question| {
                question.kind.class()
            }),
        ),
        ReadKey::Lookup {
            question:
                LookupQuestion::WorkspaceFact {
                    family, subject, ..
                },
            ..
        } if key.is_selection_authority() => Some(family.selection_class(subject)),
        _ => None,
    }
}

/// The tree part to record beside a `Split` selection read: what the analyzer's
/// manifests declare, when resolving it again reproduces the recorded answer
/// (#11607). `None` for any other read, and for a `Split` read whose
/// declaration cannot stand for its answer, which then replays only against a
/// head that is the base tree.
pub fn selection_basis(
    analyzer: &dyn IAnalyzer,
    key: &ReadKey,
) -> Option<brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis> {
    match key {
        ReadKey::Lookup {
            kind: LookupKind::ExternalSelection,
            question: LookupQuestion::ExternalSelection { question_digest },
            digest,
        } => analyzer
            .external_selection_authorities()
            .into_iter()
            .find_map(|authority| {
                authority
                    .questions()
                    .into_iter()
                    .find(|question| question.digest == *question_digest)
                    .and_then(|question| authority.basis(&question, *digest.as_bytes()))
            }),
        ReadKey::Lookup {
            question:
                LookupQuestion::WorkspaceFact {
                    family,
                    language,
                    subject,
                },
            digest,
            ..
        } if family.selection_class(subject)
            == brokk_bifrost_core::analyzer::reuse_verdict::SelectionClass::Split =>
        {
            crate::analyzer::languages::language_support(Language::Java)?
                .workspace_fact_basis(analyzer, *family, *language, subject, *digest)
        }
        _ => None,
    }
}

/// The answer of a `Split` selection read when its tree part is `basis` and the
/// environment is the head's.
///
/// Paths the answer resolves under the workspace root (an in-tree explicit
/// artifact) resolve under the head's root here, and the result is compared with
/// the recorded digest. That is sound in both directions without a root-relative
/// digest: an equal digest means the head's artifact gives the answer the base
/// recorded, and a changed artifact refuses, which is only conservative. No
/// recorded digest folds the export's temporary root: an uncertified selection
/// (explicit config paths) is never recorded, the gap identity hashes no path,
/// and a manifest-named artifact path records no tree part at all (#11607).
fn selection_answer_under_basis(
    head: &WorkspaceAnalyzer,
    key: &ReadKey,
    basis: &brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis,
) -> Option<StableDigest> {
    match key {
        ReadKey::Lookup {
            kind: LookupKind::ExternalSelection,
            question: LookupQuestion::ExternalSelection { question_digest },
            ..
        } => head
            .analyzer()
            .external_selection_authorities()
            .into_iter()
            .find_map(|authority| {
                authority
                    .questions()
                    .into_iter()
                    .find(|question| question.digest == *question_digest)
                    .map(|question| authority.answer_under_basis(&question, basis))
            })
            .flatten()
            .map(StableDigest::from_array),
        ReadKey::Lookup {
            question:
                LookupQuestion::WorkspaceFact {
                    family,
                    language,
                    subject,
                },
            ..
        } => crate::analyzer::languages::language_support(Language::Java)?
            .workspace_fact_answer_under_basis(head.analyzer(), *family, *language, subject, basis),
        _ => None,
    }
}

/// Whether every recorded selection read still holds, for an aggregate
/// evaluation recorded over a base the head may differ from (#11482, #11607).
///
/// Each read is checked by what its class allows:
/// - `EnvironmentOnly`: recomputed by the verifier its key kind already has.
/// - `ExportDetermined`: nothing to recompute when the row was produced over an
///   export of the key's tree (`base_is_export`), because the answer is a
///   function of that tree.
/// - `Split`: with an export base and a recorded tree part, the part is resolved
///   again in the head's environment and compared with the recorded answer.
/// - any other read, or any read without what its class needs: verified only
///   when `view` says the head is the base tree. Otherwise nothing here can say
///   what the base would answer today, and the answer is `Incomplete`.
///
/// Anything that is not a selection-authority lookup is `Incomplete`.
#[allow(clippy::too_many_arguments)]
pub fn verify_selection_reads(
    head: &WorkspaceAnalyzer,
    changed: &ChangedFacts,
    reads: &[crate::analyzer::semantic::read_ledger::SelectionRead],
    view: BaseView,
    base_is_export: bool,
    limits: LookupReplayLimits,
    summaries: &dyn SummaryAnswers,
    memo: &mut LookupMemo,
) -> brokk_bifrost_core::analyzer::reuse_verdict::SelectionEvidence {
    use brokk_bifrost_core::analyzer::reuse_verdict::{SelectionClass, SelectionEvidence};
    let mut recompute = Vec::new();
    for read in reads {
        let Some(class) = selection_class_of(head, &read.key) else {
            return SelectionEvidence::Incomplete;
        };
        match (class, &read.basis) {
            (SelectionClass::EnvironmentOnly, _) => recompute.push(read.key.clone()),
            (SelectionClass::ExportDetermined, _) if base_is_export => {}
            (SelectionClass::Split, Some(basis)) if base_is_export => {
                let recorded = match &read.key {
                    ReadKey::Lookup { digest, .. } => *digest,
                    _ => return SelectionEvidence::Incomplete,
                };
                if selection_answer_under_basis(head, &read.key, basis) != Some(recorded) {
                    return SelectionEvidence::Incomplete;
                }
            }
            _ if view == BaseView::HeadIsBase => recompute.push(read.key.clone()),
            _ => return SelectionEvidence::Incomplete,
        }
    }
    // The inputs a lookup never consults: every key above is a lookup.
    let unused = StableDigest::from_array([0; 32]);
    let inputs = HeadInputs {
        models: unused,
        policy_semantic_hash: unused,
        policy_source: unused,
        configuration: unused,
        epoch: unused,
    };
    if verify_read_set(head, changed, &inputs, &recompute, limits, summaries, memo).is_unchanged() {
        SelectionEvidence::Complete
    } else {
        SelectionEvidence::Incomplete
    }
}

/// The result of checking one recorded input against the selected head.
#[derive(Debug)]
pub enum KeyVerdict {
    Unchanged,
    Changed(InvalidationReason),
    /// This input could not be proved. The reason distinguishes an optional
    /// refused replay from missing evidence that requires global recomputation.
    MissingEvidence(InvalidationReason),
}

/// Verify one recorded input. The engine's base-input check will call this
/// routine against its selected snapshot when that binding is available.
#[allow(clippy::too_many_arguments)]
pub fn verify_read_key(
    artifact: DerivedArtifactId,
    head: &WorkspaceAnalyzer,
    changed: &ChangedFacts,
    inputs: &HeadInputs,
    key: &ReadKey,
    limits: LookupReplayLimits,
    summaries: &dyn SummaryAnswers,
    memo: &mut LookupMemo,
) -> KeyVerdict {
    let reason = match key {
        // An untagged manifest receipt cannot say which authority answered it.
        // A head whose build authority is a full provider different from its
        // selected view cannot prove it, so the recorded product recomputes.
        ReadKey::File {
            language, rel_path, ..
        } if super::derivation_host::untagged_metadata_receipt_is_ambiguous(
            head.analyzer(),
            *language,
            rel_path,
        ) =>
        {
            Some(InvalidationReason::VerificationUnavailable {
                artifact,
                dependency: key.canonical_digest(),
            })
        }
        ReadKey::File {
            language,
            rel_path,
            blob,
            parse_variant,
        } => match memo.head_blob(head, changed, *language, rel_path) {
            Ok(after) => {
                let file = ProjectFile::new(
                    head.analyzer().project().root().to_path_buf(),
                    Path::new(rel_path.as_ref()),
                );
                if after == Some(*blob)
                    && brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
                        head.analyzer().selected_parse_variant(&file)
                    }) != Some(*parse_variant)
                {
                    return KeyVerdict::Changed(InvalidationReason::DependencyChanged {
                        artifact,
                        dependency: key.canonical_digest(),
                    });
                }
                (after != Some(*blob)).then(|| InvalidationReason::InputContentChanged {
                    artifact,
                    before: blob_identity(Some(*blob)),
                    after: blob_identity(after),
                })
            }
            Err(_) => Some(InvalidationReason::ContentIdentityEvidenceMissing { artifact }),
        },
        // Absence must include non-source inputs, whose paths never enter
        // the analyzed map (for example package.json and Gemfile).
        ReadKey::PathAbsent { language, rel_path } => {
            match prove_path_absent(
                head.analyzer(),
                *language,
                rel_path,
                || changed.head_blob(*language, rel_path),
                Some(&mut memo.full_absence),
            ) {
                Ok(()) => None,
                Err(PathAbsentRefusal::AmbiguousMetadataReceipt) => {
                    Some(InvalidationReason::VerificationUnavailable {
                        artifact,
                        dependency: key.canonical_digest(),
                    })
                }
                Err(PathAbsentRefusal::EvidenceDenied | PathAbsentRefusal::Unproven) => {
                    Some(InvalidationReason::ContentIdentityEvidenceMissing { artifact })
                }
                Err(PathAbsentRefusal::PresentInHead(blob)) => {
                    Some(InvalidationReason::InputContentChanged {
                        artifact,
                        before: blob_identity(None),
                        after: blob_identity(Some(blob)),
                    })
                }
            }
        }
        // A metadata read names the authority it used. Re-resolve the same
        // question through the head's build authority and compare the typed
        // answer digest; an answer the authority cannot prove fails closed.
        ReadKey::Lookup {
            kind: LookupKind::WorkspaceFact,
            question:
                LookupQuestion::WorkspaceFact {
                    family: WorkspaceFactFamily::WorkspaceMetadata,
                    language,
                    subject: FactSubject::File { rel_path },
                },
            digest,
        } => match memo.metadata_answer(head, *language, rel_path) {
            Some(after) if after == *digest => None,
            Some(after) => Some(InvalidationReason::DependencyFingerprintChanged {
                artifact,
                before: *digest,
                after,
            }),
            None => Some(InvalidationReason::VerificationUnavailable {
                artifact,
                dependency: key.canonical_digest(),
            }),
        },
        ReadKey::Index { family, key } => {
            if !changed.is_complete() {
                // A changed-key set that could not be completed is smaller
                // than the truth, and a smaller set would let a changed
                // name pass. The absence of evidence is not evidence.
                Some(InvalidationReason::ContentIdentityEvidenceMissing { artifact })
            } else {
                changed
                    .contains(*family, key)
                    .then_some(InvalidationReason::DependencyChanged {
                        artifact,
                        dependency: ReadKey::index(*family, key).canonical_digest(),
                    })
            }
        }
        ReadKey::Lookup {
            kind: LookupKind::ExternalSelection,
            question,
            digest,
        } => {
            let answer = memo.external_selection_answer(
                head.analyzer(),
                || head.analyzer().external_selection_authorities(),
                question,
                &head
                    .analyzer()
                    .active_query_cancellation()
                    .unwrap_or_default(),
            );
            match answer {
                LookupReplayAnswer::Unavailable => {
                    Some(InvalidationReason::VerificationUnavailable {
                        artifact,
                        dependency: key.canonical_digest(),
                    })
                }
                LookupReplayAnswer::Answer(answer) => {
                    (answer != Some(*digest)).then(|| InvalidationReason::DependencyChanged {
                        artifact,
                        dependency: key.canonical_digest(),
                    })
                }
            }
        }
        // A procedure-summary read is the one lookup whose absence is not
        // evidence of a change. A head that has not solved anything
        // retains no summary at all, so replaying every recorded summary
        // read against a cold repository would answer absence for all of
        // them and recompute every unit that ever crossed the summary
        // funnel -- which is every typestate root. What carries the
        // dependency instead is the closure the recorder names beside the
        // summary: one `Artifact` key per member, verified by fingerprint
        // against what the head would derive from those files now. So an
        // admissible cold summary absence holds. A failed probe never proves
        // that absence; a retained admissible summary with different content
        // reports a content change.
        ReadKey::Lookup {
            kind: LookupKind::ProcedureSummary,
            question,
            digest,
        } => match memo.answer_for_verification(
            head,
            LookupKind::ProcedureSummary,
            question,
            limits,
            summaries,
        ) {
            LookupReplayAnswer::Unavailable => Some(InvalidationReason::VerificationUnavailable {
                artifact,
                dependency: key.canonical_digest(),
            }),
            LookupReplayAnswer::Answer(None) => None,
            LookupReplayAnswer::Answer(Some(replayed))
                if replayed == crate::analyzer::read_ledger::absent_summary_digest() =>
            {
                None
            }
            LookupReplayAnswer::Answer(Some(replayed)) if replayed != *digest => {
                Some(InvalidationReason::DependencyFingerprintChanged {
                    artifact,
                    before: *digest,
                    after: replayed,
                })
            }
            LookupReplayAnswer::Answer(Some(_)) => None,
        },
        ReadKey::Lookup {
            kind,
            question,
            digest,
        } => match kind {
            LookupKind::Derivation(_) => {
                let answer = memo.derivation_answer(head, *kind, question, limits);
                match answer {
                    LookupReplayAnswer::Answer(Some(after)) if after != *digest => {
                        Some(InvalidationReason::DependencyFingerprintChanged {
                            artifact,
                            before: *digest,
                            after,
                        })
                    }
                    LookupReplayAnswer::Answer(Some(_)) => None,
                    LookupReplayAnswer::Answer(None) => {
                        Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact })
                    }
                    LookupReplayAnswer::Unavailable => {
                        Some(InvalidationReason::VerificationUnavailable {
                            artifact,
                            dependency: key.canonical_digest(),
                        })
                    }
                }
            }
            LookupKind::Callees => match memo.callees_answer(head, question, limits) {
                LookupReplayAnswer::Answer(None) => {
                    Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact })
                }
                LookupReplayAnswer::Unavailable => {
                    Some(InvalidationReason::VerificationUnavailable {
                        artifact,
                        dependency: key.canonical_digest(),
                    })
                }
                LookupReplayAnswer::Answer(Some(replayed)) if replayed != *digest => {
                    Some(InvalidationReason::DependencyFingerprintChanged {
                        artifact,
                        before: *digest,
                        after: replayed,
                    })
                }
                LookupReplayAnswer::Answer(Some(_)) => None,
            },
            LookupKind::SelectedReceiverProof
            | LookupKind::StoredSemanticIrPublication
            | LookupKind::RustCopyAbsence
            | LookupKind::RustMacroInvocations
            | LookupKind::RustBoundTraitImplInventory
            | LookupKind::RustTraitsImplementedByInventory
            | LookupKind::RustAliasBlobInventory
            | LookupKind::RustUnresolvedTraitImplInventory
            | LookupKind::RustModuleImportCandidateInventory
            | LookupKind::RustIdentifierOccurrenceInventory
            | LookupKind::RustDropSubject
            | LookupKind::RustDropInventory
            | LookupKind::StructuralNameInventory
            | LookupKind::StructuralRoleNameInventory
            | LookupKind::StructuralRecoveredInventory
            | LookupKind::StructuralUnreadItemInventory
            | LookupKind::ResolvedName
            | LookupKind::CertifiedDefinitionAnswer
            | LookupKind::Definitions
            | LookupKind::IdentifierCandidates
            | LookupKind::ShortNameCandidates
            | LookupKind::DeclarationFacts
            | LookupKind::DeclarationCandidates
            | LookupKind::SignatureMetadata
            | LookupKind::Callers
            | LookupKind::Usages
            | LookupKind::ReferenceCandidates
            | LookupKind::Descendants
            | LookupKind::Importers
            | LookupKind::ExtraPossibleImporters
            | LookupKind::Dispatch
            | LookupKind::ProcedureDispatch
            | LookupKind::ArgumentClasses
            | LookupKind::ConditionalDispatch
            | LookupKind::RustDeclarationPlacements
            | LookupKind::WorkspaceFact => {
                match memo.answer_for_verification(head, *kind, question, limits, summaries) {
                    LookupReplayAnswer::Answer(None) => {
                        Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact })
                    }
                    LookupReplayAnswer::Unavailable => {
                        Some(InvalidationReason::VerificationUnavailable {
                            artifact,
                            dependency: key.canonical_digest(),
                        })
                    }
                    LookupReplayAnswer::Answer(Some(replayed)) if replayed != *digest => {
                        Some(InvalidationReason::DependencyFingerprintChanged {
                            artifact,
                            before: *digest,
                            after: replayed,
                        })
                    }
                    LookupReplayAnswer::Answer(Some(_)) => None,
                }
            }
            LookupKind::ProcedureSummary | LookupKind::ExternalSelection => {
                unreachable!("handled by preceding arm")
            }
        },
        ReadKey::Artifact { id, rel_path } => {
            verify_artifact(head, artifact, *id, rel_path.as_deref())
        }
        ReadKey::Scope {
            languages,
            identity,
        } => match head
            .analyzer()
            .workspace_content_identities()
            .and_then(|identities| identities.scope(|language| languages.contains(&language)))
        {
            None => Some(InvalidationReason::ContentIdentityEvidenceMissing { artifact }),
            Some(head_identity) if head_identity != *identity => {
                Some(InvalidationReason::DependencyChanged {
                    artifact,
                    dependency: key.canonical_digest(),
                })
            }
            Some(_) => None,
        },
        ReadKey::Models(models) => {
            (*models != inputs.models).then_some(InvalidationReason::DependencyFingerprintChanged {
                artifact,
                before: *models,
                after: inputs.models,
            })
        }
        ReadKey::Policy {
            semantic_hash,
            source,
        } => (*semantic_hash != inputs.policy_semantic_hash || *source != inputs.policy_source)
            .then(|| InvalidationReason::DependencyFingerprintChanged {
                artifact,
                before: key.canonical_digest(),
                after: ReadKey::Policy {
                    semantic_hash: inputs.policy_semantic_hash,
                    source: inputs.policy_source,
                }
                .canonical_digest(),
            }),
        ReadKey::Configuration(configuration) => (*configuration != inputs.configuration)
            .then_some(InvalidationReason::DependencyFingerprintChanged {
                artifact,
                before: *configuration,
                after: inputs.configuration,
            }),
        ReadKey::Epoch(epoch) => {
            (*epoch != inputs.epoch).then_some(InvalidationReason::EpochChanged {
                artifact,
                before: *epoch,
                after: inputs.epoch,
            })
        }
    };
    match reason {
        None => KeyVerdict::Unchanged,
        Some(reason @ InvalidationReason::VerificationUnavailable { .. })
        | Some(reason @ InvalidationReason::ContentIdentityEvidenceMissing { .. })
        | Some(reason @ InvalidationReason::ReverseDependencyEvidenceMissing { .. }) => {
            KeyVerdict::MissingEvidence(reason)
        }
        Some(reason) => KeyVerdict::Changed(reason),
    }
}

/// Whether the head still derives the artifact a unit consumed.
///
/// Only a semantic artifact is recorded today, and only with the file it is
/// derived from; the head's identity for that file is derived from its source
/// without materializing anything. An artifact key that names no file, or
/// names a family with no recomputation, cannot be checked at all -- that is a
/// missing proof, not a proof of sameness.
fn verify_artifact(
    head: &WorkspaceAnalyzer,
    unit: DerivedArtifactId,
    recorded: DerivedArtifactId,
    rel_path: Option<&str>,
) -> Option<InvalidationReason> {
    if recorded.kind() != DerivedArtifactKind::SemanticArtifact {
        return Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact: unit });
    }
    let Some(rel_path) = rel_path else {
        return Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact: unit });
    };
    let Some(file) = analyzed_file(head.analyzer(), rel_path) else {
        return Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact: unit });
    };
    let current = head
        .current_semantic_artifact_fingerprint(&file, ARTIFACT_CURRENCY_SOURCE_BYTES)
        .ok()
        .flatten();
    match current {
        None => Some(InvalidationReason::ReverseDependencyEvidenceMissing { artifact: unit }),
        Some(fingerprint) if fingerprint != recorded.fingerprint() => {
            Some(InvalidationReason::DependencyArtifactChanged {
                artifact: unit,
                dependency: recorded,
                recomputed: DerivedArtifactId::semantic_artifact(fingerprint),
            })
        }
        Some(_) => None,
    }
}

/// Ask the project for a path the analyzed source map does not cover. Project
/// snapshots retain raw-byte blob identity and honor selected configuration
/// revisions.
fn head_path_blob(
    head: &WorkspaceAnalyzer,
    language: Language,
    rel_path: &str,
) -> std::io::Result<Option<Oid>> {
    let analyzer = match head {
        WorkspaceAnalyzer::Multi(multi) => multi
            .delegates()
            .get(&language)
            .map_or_else(|| head.analyzer(), |delegate| delegate.analyzer()),
        WorkspaceAnalyzer::Empty(_) => head.analyzer(),
    };
    selected_head_path_blob(analyzer, language, rel_path)
}

pub(crate) fn selected_head_path_blob(
    analyzer: &dyn crate::analyzer::IAnalyzer,
    language: Language,
    rel_path: &str,
) -> std::io::Result<Option<Oid>> {
    if analyzer.selected_path_evidence_denied(language, Path::new(rel_path)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("selected path unavailable: {rel_path}"),
        ));
    }
    let project = analyzer.project_for_language(language);
    let Some(file) = project.file_by_rel_path(Path::new(rel_path)) else {
        use brokk_bifrost_core::analyzer::project::SelectedPathAbsence;
        return match project.probe_selected_path_absence(Path::new(rel_path)) {
            SelectedPathAbsence::Absent => Ok(None),
            SelectedPathAbsence::Unavailable => Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("selected path unavailable: {rel_path}"),
            )),
            SelectedPathAbsence::Present | SelectedPathAbsence::Unknown => Err(
                std::io::Error::other(format!("selected path absence unproven: {rel_path}")),
            ),
        };
    };
    project
        .read_file_snapshot(&file)
        .map(|source| Some(source.oid()))
}

/// A blob identity as a `StableDigest`, so an absent blob and a present one
/// are different values a reason can print.
fn blob_identity(blob: Option<Oid>) -> StableDigest {
    match blob {
        Some(blob) => StableDigest::sha256(blob.as_bytes()),
        None => StableDigest::sha256(b"bifrost-read-ledger:absent-blob:v1"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::read_ledger::read_set_digest;
    use crate::analyzer::workspace::EmptyAnalyzer;
    use crate::analyzer::{FilesystemProject, Project};
    use brokk_bifrost_store::analyzer::store::policy_units::{
        PolicyUnitPartitionRow, PolicyUnitRow, PolicyUnitRowKey,
    };
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    type IndexKeys = Vec<(IndexFamily, Box<[u8]>)>;

    #[derive(Clone)]
    struct FactIndex {
        language: Language,
        normalized: Vec<CodeUnit>,
        file: ProjectFile,
        blob: Oid,
        rows: Vec<(Oid, IndexKeys)>,
    }
    impl WorkspaceFactIndex for FactIndex {
        fn fact_index_language(&self) -> Language {
            self.language
        }
        fn identity_inputs_digest(&self) -> Option<StableDigest> {
            Some(StableDigest::sha256(b"fake identity inputs"))
        }
        fn declaration_facts_digest(&self, _: &CodeUnit) -> StableDigest {
            unimplemented!()
        }
        fn signature_metadata_digest(&self, _: &CodeUnit) -> StableDigest {
            unimplemented!()
        }
        fn definition_answer_digest(&self, _: &str) -> StableDigest {
            unimplemented!()
        }
        fn normalized_tail_candidates(&self, key: &str) -> Option<Vec<CodeUnit>> {
            Some(
                self.normalized
                    .iter()
                    .filter(|unit| unit.fq_name() == key)
                    .cloned()
                    .collect(),
            )
        }
        fn identifier_candidate_answer_digest(&self, _: &str) -> StableDigest {
            unimplemented!()
        }
        fn short_name_candidate_answer_digest(&self, _: &str) -> StableDigest {
            unimplemented!()
        }
        fn analyzed_blobs(&self) -> Option<Vec<(ProjectFile, Oid)>> {
            Some(vec![(self.file.clone(), self.blob)])
        }
        fn is_selected_configuration_input(&self, path: &Path) -> bool {
            path == Path::new("pyproject.toml")
        }
        fn selected_configuration_input_blobs(&self) -> Option<Vec<(ProjectFile, Oid)>> {
            Some(
                if self.is_selected_configuration_input(self.file.rel_path()) {
                    vec![(self.file.clone(), self.blob)]
                } else {
                    Vec::new()
                },
            )
        }
        fn refused_source_blobs(
            &self,
        ) -> Result<Vec<(ProjectFile, Oid)>, brokk_bifrost_store_api::error::StoreError> {
            Ok(Vec::new())
        }
        fn blob_index_keys(
            &self,
            _: &ProjectFile,
            blob: Oid,
        ) -> Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>> {
            self.rows
                .iter()
                .find(|(id, _)| *id == blob)
                .map(|(_, keys)| {
                    keys.iter()
                        .map(|(family, key)| (*family, key.clone(), StableDigest::sha256(key)))
                        .collect()
                })
        }
        fn stored_blob_index_keys(
            &self,
            file: &ProjectFile,
            blob: Oid,
            _: &str,
        ) -> Option<Vec<brokk_bifrost_store_api::IndexEntryDigest>> {
            self.blob_index_keys(file, blob)
        }
    }
    fn fixture_index(root: &Path, source: &str) -> FactIndex {
        let blob = |text: &str| Oid::hash_object(git2::ObjectType::Blob, text.as_bytes()).unwrap();
        let file = ProjectFile::new(root.to_path_buf(), "app.py");
        file.write(source).unwrap();
        FactIndex {
            language: Language::Python,
            normalized: Vec::new(),
            file,
            blob: blob(source),
            // An independent, handwritten fact-store oracle. No parsing or
            // fact production is under test at this replay boundary.
            rows: vec![
                (
                    blob("def before():\n    pass\n"),
                    vec![(
                        IndexFamily::DefinitionExact,
                        Box::from(b"before".as_slice()),
                    )],
                ),
                (
                    blob("def after():\n    pass\n"),
                    vec![(IndexFamily::DefinitionExact, Box::from(b"after".as_slice()))],
                ),
            ],
        }
    }
    fn workspace(root: &Path, index: Option<FactIndex>) -> WorkspaceAnalyzer {
        use crate::analyzer::multi_analyzer::{AnalyzerDelegate, MultiAnalyzer};
        let analyzer = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: std::sync::Arc::new(crate::TestProject::new(root, Language::Python)),
            language: Language::Python,
            index: index
                .map(|index| std::sync::Arc::new(index) as std::sync::Arc<dyn WorkspaceFactIndex>),
            definitions: Vec::new(),
            complete_symbol_index: true,
        };
        WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([(Language::Python, AnalyzerDelegate::new(analyzer))]),
        )))
    }
    fn workspace_fixture(source: &str) -> (tempfile::TempDir, WorkspaceAnalyzer) {
        let root = tempfile::tempdir().unwrap();
        let index = fixture_index(root.path(), source);
        let head = workspace(root.path(), Some(index));
        (root, head)
    }

    #[test]
    #[hardwon(
        "#11967: a Callers read digest ignored caller-site proof, so a proof-filtering consumer reused a stale result"
    )]
    fn callers_proof_change_invalidates_read() {
        use crate::analyzer::usages::call_relations::{
            CallRelationResult, CallSite, call_relation_answer_digest,
        };
        use crate::analyzer::usages::get_definition::call_sites::CallSyntaxKind;
        use crate::analyzer::usages::{UsageProof, UsageProofAuthority};
        let (root, head) = workspace_fixture("");
        let file = ProjectFile::new(root.path(), "caller.py");
        let caller = CodeUnit::new(
            file.clone(),
            crate::analyzer::CodeUnitType::Function,
            "",
            "caller",
        );
        let callee = CodeUnit::new(
            file.clone(),
            crate::analyzer::CodeUnitType::Function,
            "",
            "target",
        );
        let range = crate::analyzer::Range {
            start_byte: 10,
            end_byte: 18,
            start_line: 1,
            end_line: 1,
        };
        let mut answer = CallRelationResult {
            sites: vec![CallSite {
                file,
                range,
                callee_range: range,
                caller,
                callee: callee.clone(),
                kind: CallSyntaxKind::Function,
                proof: UsageProof::Proven,
                receiver: None,
                arguments: Vec::new(),
            }],
            ..Default::default()
        };
        let before = call_relation_answer_digest(&answer);
        let question = LookupQuestion::declaration(&callee);
        let key = ReadKey::lookup(LookupKind::Callers, question.clone(), before);
        let limits = LookupReplayLimits::default();
        // Seed the replay memo with a constructed producer answer, keeping the
        // actual read-verification and invalidation path under test.
        let verify = |result: &CallRelationResult| {
            let mut memo = LookupMemo::new();
            memo.answers.insert(
                (
                    LookupReplayRoute::Generic,
                    LookupKind::Callers,
                    question.clone(),
                    Some(limits),
                ),
                LookupReplayAnswer::Answer(Some(call_relation_answer_digest(result))),
            );
            verify_read_set(
                &head,
                &ChangedFacts::between(&head, &head),
                &inputs(),
                std::slice::from_ref(&key),
                limits,
                &NoSummaryAnswers,
                &mut memo,
            )
        };
        assert!(verify(&answer).is_unchanged());
        answer.sites[0].proof = UsageProof::Unproven;
        assert_ne!(before, call_relation_answer_digest(&answer));
        assert!(!verify(&answer).is_unchanged());
        let unproven = call_relation_answer_digest(&answer);
        answer.sites.push(CallSite {
            proof: UsageProof::Proven,
            ..answer.sites[0].clone()
        });
        assert_ne!(unproven, call_relation_answer_digest(&answer));
        answer.sites.reverse();
        let both = call_relation_answer_digest(&answer);
        answer.sites.push(answer.sites[0].clone());
        assert_eq!(both, call_relation_answer_digest(&answer));
        answer.proof_authority = UsageProofAuthority::Native;
        assert_ne!(both, call_relation_answer_digest(&answer));
        assert!(!verify(&answer).is_unchanged());
    }

    #[test]
    fn claimed_configuration_differences_keep_the_enumerated_keys_complete() {
        let (root, head) = workspace_fixture("def before():\n    pass\n");
        let mut index = fixture_index(root.path(), "def before():\n    pass\n");
        index.file = ProjectFile::new(root.path(), "pyproject.toml");
        let indexes = [(Language::Python, &index as &dyn WorkspaceFactIndex)]
            .into_iter()
            .collect::<HashMap<_, _>>();
        let path = Box::<str>::from("pyproject.toml");
        let base_blob = Oid::hash_object(git2::ObjectType::Blob, b"old configuration").unwrap();
        let base = vec![(path.clone(), base_blob)];
        let base_map = [(path.clone(), base_blob)]
            .into_iter()
            .collect::<HashMap<_, _>>();
        // Only the input's own language enumerates its keys: an analysis of
        // the same path by another language leaves this input unenumerated.
        for (owner, claimed) in [
            (None, false),
            (Some(Language::TypeScript), false),
            (Some(Language::Python), true),
        ] {
            let analyzed = owner
                .map(|owner| {
                    (
                        owner,
                        [(path.clone(), (index.file.clone(), index.blob))]
                            .into_iter()
                            .collect::<HashMap<_, _>>(),
                    )
                })
                .into_iter()
                .collect::<HashMap<_, _>>();
            let mut facts = ChangedFacts::between(&head, &head);
            facts.delta.record_input_differences(
                &indexes,
                &analyzed,
                head.analyzer().project(),
                &base,
                &base_map,
            );
            assert_eq!(facts.is_complete(), claimed);
            assert!(
                facts
                    .changed_paths()
                    .any(|(_, path)| path == "pyproject.toml")
            );
            // Repeated input observations are a set, including unenumerated paths.
            facts.delta.record_input_differences(
                &indexes,
                &analyzed,
                head.analyzer().project(),
                &base,
                &base_map,
            );
            assert_eq!(facts.delta.unenumerated.len(), usize::from(!claimed));
        }
    }

    fn inputs() -> HeadInputs {
        let digest = StableDigest::sha256(b"test non-source inputs");
        HeadInputs {
            models: digest,
            policy_semantic_hash: digest,
            policy_source: digest,
            configuration: digest,
            epoch: digest,
        }
    }

    #[test]
    #[hardwon(
        "#12820: a quiet verification probe leaked the head's stored update error into the caller's policy completion owner"
    )]
    fn fingerprint_only_receipt_refuses_stored_workspace_update_failure() {
        let (_root, head) = workspace_fixture("");
        let WorkspaceAnalyzer::Multi(analyzer) = head else {
            unreachable!("fixture builds a multi-analyzer");
        };
        let head = WorkspaceAnalyzer::Multi(Box::new(analyzer.failed_update(
            std::io::Error::other("failed workspace update"),
            &std::collections::BTreeSet::new(),
        )));
        use crate::analyzer::i_analyzer::PolicyCompletionOwner;
        use crate::analyzer::{AnalyzerQueryScope, EvaluationExecution, IAnalyzer, ReadLedger};
        let caller = crate::analyzer::multi_analyzer::MultiAnalyzer::default();
        let execution = Arc::new(EvaluationExecution::default());
        let _execution = execution.install();
        let owner = Arc::new(PolicyCompletionOwner::default());
        let _owner = owner.install();
        let ledger = Arc::new(ReadLedger::new());
        let _reads = AnalyzerQueryScope::with_read_ledger(&caller, Arc::clone(&ledger));
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(&caller);
        let error = brokk_bifrost_store_api::error::StoreError::new("existing caller failure");
        caller.record_query_failure(error.clone());
        let reasons = outer.captured_read_incompleteness();
        let channels = ledger.channels();
        let errors = owner
            .errors()
            .iter()
            .map(|error| error.id())
            .collect::<Vec<_>>();
        let caller_verdict = execution.verdict();
        let inputs = inputs();
        for key in [
            ReadKey::Models(inputs.models),
            ReadKey::Configuration(inputs.configuration),
            ReadKey::Epoch(inputs.epoch),
        ] {
            let verdict = verify_read_set(
                &head,
                &ChangedFacts::between(&head, &head),
                &inputs,
                std::slice::from_ref(&key),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            let ReadVerdict::Changed(changed) = verdict else {
                panic!("failed head must refuse fingerprint verification: {key:?}");
            };
            assert_eq!(changed.key, key);
            assert!(matches!(
                changed.reason,
                InvalidationReason::VerificationUnavailable { .. }
            ));
            assert_eq!(outer.captured_read_incompleteness(), reasons);
            assert_eq!(outer.store_error(), Some(error.clone()));
            assert_eq!(ledger.channels(), channels);
            assert!(ledger.keys().is_empty());
            assert_eq!(
                owner
                    .errors()
                    .iter()
                    .map(|error| error.id())
                    .collect::<Vec<_>>(),
                errors
            );
            assert_eq!(execution.verdict(), caller_verdict);
        }
    }

    #[test]
    #[hardwon(
        "#12820: an inadmissible verification scope narrowed missing artifact evidence to unit-only refusal"
    )]
    fn missing_artifact_evidence_survives_inadmissible_scope() {
        let (_root, head) = workspace_fixture("");
        let WorkspaceAnalyzer::Multi(analyzer) = head else {
            unreachable!("fixture builds a multi-analyzer");
        };
        let head = WorkspaceAnalyzer::Multi(Box::new(analyzer.failed_update(
            std::io::Error::other("failed workspace update"),
            &std::collections::BTreeSet::new(),
        )));
        let key = ReadKey::Artifact {
            id: DerivedArtifactId::semantic_artifact(StableDigest::sha256(b"artifact")),
            rel_path: Some("unindexed.py".into()),
        };
        let artifact = DerivedArtifactId::new(
            DerivedArtifactKind::PolicyEvaluationUnit,
            read_set_digest(std::slice::from_ref(&key)).digest(),
        );
        let verdict = verify_read_set_for_artifact(
            artifact,
            &head,
            &ChangedFacts::between(&head, &head),
            &inputs(),
            std::slice::from_ref(&key),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        let changed = verdict
            .changed()
            .expect("missing artifact must refuse reuse");
        assert_eq!(changed.key, key);
        assert_eq!(
            changed.reason,
            InvalidationReason::ReverseDependencyEvidenceMissing { artifact }
        );
    }

    #[test]
    #[hardwon(
        "#12820: the inadmissible-scope check replaced missing content-identity evidence with VerificationUnavailable, keeping a sliced policy evaluation"
    )]
    fn missing_content_identity_evidence_survives_inadmissible_scope() {
        let (root, head) = workspace_fixture("def before():\n    pass\n");
        let WorkspaceAnalyzer::Multi(analyzer) = head else {
            unreachable!("fixture builds a multi-analyzer");
        };
        let head = WorkspaceAnalyzer::Multi(Box::new(analyzer.failed_update(
            std::io::Error::other("failed workspace update"),
            &std::collections::BTreeSet::new(),
        )));
        let base = workspace(root.path(), None);
        let changed = ChangedFacts::between(&base, &head);
        let key = ReadKey::index(IndexFamily::DefinitionExact, b"before");
        let artifact = DerivedArtifactId::new(
            DerivedArtifactKind::PolicyEvaluationUnit,
            read_set_digest(std::slice::from_ref(&key)).digest(),
        );
        let verdict = verify_read_set_for_artifact(
            artifact,
            &head,
            &changed,
            &inputs(),
            std::slice::from_ref(&key),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        let changed = verdict
            .changed()
            .expect("incomplete index evidence must refuse reuse");
        assert_eq!(changed.key, key);
        assert!(matches!(
            changed.reason,
            InvalidationReason::ContentIdentityEvidenceMissing { .. }
        ));
    }

    #[test]
    #[hardwon("#12820: cancelled receipt verification continued probing later file keys")]
    fn cancelled_receipt_stops_before_file_probe() {
        let (root, head) = workspace_fixture("");
        let inputs = inputs();
        let file = ProjectFile::new(root.path(), "uncached.py");
        file.write("pass\n").unwrap();
        let keys = [
            ReadKey::Models(inputs.models),
            ReadKey::Configuration(inputs.configuration),
            ReadKey::Epoch(inputs.epoch),
            ReadKey::File {
                language: Language::Python,
                rel_path: "uncached.py".into(),
                blob: Oid::hash_object(git2::ObjectType::Blob, b"pass\n").unwrap(),
                parse_variant: brokk_bifrost_core::gitblob::ParseVariant::Empty,
            },
        ];
        let changed = ChangedFacts::between(&head, &head);
        assert!(changed.head_blob(Language::Python, "uncached.py").is_none());
        let mut memo = LookupMemo::new();
        // Prove this key would populate the raw-file memo without cancellation.
        assert!(
            verify_read_set(
                &head,
                &changed,
                &inputs,
                &keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut memo,
            )
            .is_unchanged()
        );
        assert_eq!(memo.raw_blobs.len(), 1);
        let cancellation = CancellationToken::default();
        let _scope = AnalyzerQueryScope::with_cancellation(head.analyzer(), &cancellation);
        cancellation.cancel();
        let mut memo = LookupMemo::new();
        let verdict = verify_read_set(
            &head,
            &changed,
            &inputs,
            &keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut memo,
        );
        assert!(matches!(
            verdict
                .changed()
                .expect("cancelled verification must refuse reuse")
                .reason,
            InvalidationReason::VerificationUnavailable { .. }
        ));
        assert!(
            memo.raw_blobs.is_empty(),
            "cancelled pass probed a later file"
        );
    }

    #[test]
    fn selected_language_inventory_verifies_content_edits_and_membership() {
        let _rules = crate::analyzer::test_support::pinned_view_fixture::install();
        let project = crate::inline_project::InlineTestProject::with_language(Language::Ruby)
            .file("app.rb", "first = 1\n")
            .build();
        let head = project.certified_workspace_analyzer(Default::default());
        let answer = super::super::workspace_authority::selected_language_file_inventory_answer(
            head.analyzer(),
            Language::Ruby,
        )
        .unwrap();
        let question = LookupQuestion::WorkspaceFact {
            family: WorkspaceFactFamily::SelectedLanguageFileInventory,
            language: Language::Ruby,
            subject: FactSubject::Whole,
        };
        let verify = |workspace: &WorkspaceAnalyzer| {
            answer_workspace_fact(
                workspace,
                &NoSummaryAnswers,
                WorkspaceFactFamily::SelectedLanguageFileInventory,
                Language::Ruby,
                &FactSubject::Whole,
                LookupReplayLimits::default(),
            )
        };
        assert_eq!(verify(&head), Some(answer));
        let app = project.file("app.rb");
        let added = project.file("added.rb");
        app.write("first = 2\n").unwrap();
        added.write("second = 1\n").unwrap();
        assert_eq!(verify(&head), Some(answer));
        let updated = head.update(&std::collections::BTreeSet::from([app.clone(), added]));
        let updated_answer = verify(&updated).unwrap();
        assert_ne!(updated_answer, answer);
        app.write("first = 3\n").unwrap();
        assert_eq!(verify(&updated), Some(updated_answer));
        let edited = updated.update(&std::collections::BTreeSet::from([app]));
        assert_eq!(verify(&edited), Some(updated_answer));
        let key = ReadKey::lookup(LookupKind::WorkspaceFact, question, answer);
        assert!(
            !verify_read_set(
                &edited,
                &ChangedFacts::between(&head, &edited),
                &inputs(),
                &[key],
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        );
    }

    #[test]
    #[hardwon(
        "#10470: a provisional verifier ledger was confused with an ordinary product capture"
    )]
    fn verifier_local_capture_keeps_public_product_guard_and_generic_computation() {
        let (_root, head) = workspace_fixture("def before():\n    pass\n");
        let question = LookupQuestion::WorkspaceFact {
            family: WorkspaceFactFamily::WorkspaceFileInventory,
            language: Language::None,
            subject: FactSubject::Whole,
        };
        let limits = LookupReplayLimits::default();
        let digest = super::super::workspace_authority::workspace_file_set_answers(
            head.analyzer().project(),
        )
        .unwrap()
        .inventory;
        let key = ReadKey::lookup(LookupKind::WorkspaceFact, question.clone(), digest);
        let mut memo = LookupMemo::new();
        for _ in 0..2 {
            assert!(
                verify_read_set(
                    &head,
                    &ChangedFacts::between(&head, &head),
                    &inputs(),
                    std::slice::from_ref(&key),
                    limits,
                    &NoSummaryAnswers,
                    &mut memo
                )
                .is_unchanged(),
                "actual verifier's provisional ledger is not a product capture"
            );
        }
        let (guarded, reads) = crate::analyzer::capture_query_reads(head.analyzer(), || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                LookupMemo::new().answer(
                    &head,
                    LookupKind::WorkspaceFact,
                    &question,
                    limits,
                    &NoSummaryAnswers,
                )
            }))
        });
        assert!(
            reads.unattributed_reads() > 0,
            "the public product-capture guard remains active"
        );
        assert_eq!(guarded.is_err(), cfg!(debug_assertions));
    }

    #[test]
    fn certified_definition_questions_refuse_changed_normalization_and_delegate_sets() {
        let (_root, head) = workspace_fixture("def before():\n    pass\n");
        let scope = AnalyzerQueryScope::new(head.analyzer());
        let _token = scope.token();
        for kind in [
            CertifiedDefinitionKind::Exact,
            CertifiedDefinitionKind::NormalizedTail,
            CertifiedDefinitionKind::Identifier,
        ] {
            let question = LookupQuestion::CertifiedDefinition {
                kind,
                name: "missing".into(),
                delegates: vec![Language::Python],
                normalization_version: (kind == CertifiedDefinitionKind::NormalizedTail)
                    .then_some(DEFINITION_NORMALIZED_TAIL_VERSION),
            };
            assert!(
                certified_definition_answer_digest(head.analyzer(), &question).is_some(),
                "{kind:?}"
            );
            let LookupQuestion::CertifiedDefinition { delegates, .. } = &question else {
                unreachable!()
            };
            assert_eq!(delegates.as_slice(), &[Language::Python]);
            let mut changed_delegates = question.clone();
            if let LookupQuestion::CertifiedDefinition { delegates, .. } = &mut changed_delegates {
                delegates.push(Language::Rust);
            }
            assert!(
                certified_definition_answer_digest(head.analyzer(), &changed_delegates).is_none()
            );
            if kind == CertifiedDefinitionKind::NormalizedTail {
                let mut stale = question;
                if let LookupQuestion::CertifiedDefinition {
                    normalization_version,
                    ..
                } = &mut stale
                {
                    *normalization_version = Some(DEFINITION_NORMALIZED_TAIL_VERSION + 1);
                }
                assert!(certified_definition_answer_digest(head.analyzer(), &stale).is_none());
            }
        }
    }

    #[test]
    fn certified_exact_and_identifier_answers_detect_new_definition_in_another_file() {
        use crate::analyzer::multi_analyzer::{AnalyzerDelegate, MultiAnalyzer};
        let root = tempfile::tempdir().unwrap();
        let project = std::sync::Arc::new(crate::TestProject::new(root.path(), Language::Python));
        let build = |definitions: Vec<CodeUnit>| {
            let delegate = crate::analyzer::packs_document::tests::CatalogWorkspace {
                project: project.clone(),
                language: Language::Python,
                index: Some(std::sync::Arc::new(fixture_index(root.path(), ""))),
                definitions,
                complete_symbol_index: true,
            };
            WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
                std::collections::BTreeMap::from([(
                    Language::Python,
                    AnalyzerDelegate::new(delegate),
                )]),
            )))
        };
        let base = build(Vec::new());
        let added = CodeUnit::new(
            ProjectFile::new(root.path(), "other.py"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "target",
        );
        let head = build(vec![added]);
        let normalized_added = CodeUnit::new(
            ProjectFile::new(root.path(), "normalized.py"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "target",
        );
        let normalized_head = workspace(
            root.path(),
            Some(FactIndex {
                normalized: vec![normalized_added],
                ..fixture_index(root.path(), "")
            }),
        );
        let normalized_question = LookupQuestion::CertifiedDefinition {
            kind: CertifiedDefinitionKind::NormalizedTail,
            name: "target".into(),
            delegates: vec![Language::Python],
            normalization_version: Some(DEFINITION_NORMALIZED_TAIL_VERSION),
        };
        assert_ne!(
            certified_definition_answer_digest(base.analyzer(), &normalized_question),
            certified_definition_answer_digest(normalized_head.analyzer(), &normalized_question),
            "a normalized-tail negative answer survived an added definition"
        );
        let normalized_key = ReadKey::lookup(
            LookupKind::CertifiedDefinitionAnswer,
            normalized_question,
            certified_definition_answer_digest(
                base.analyzer(),
                &LookupQuestion::certified_definition(
                    CertifiedDefinitionKind::NormalizedTail,
                    "target",
                    [Language::Python],
                ),
            )
            .unwrap(),
        );
        assert!(
            verify_read_set(
                &base,
                &ChangedFacts::between(&base, &base),
                &inputs(),
                std::slice::from_ref(&normalized_key),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        );
        assert!(
            !verify_read_set(
                &normalized_head,
                &ChangedFacts::between(&base, &normalized_head),
                &inputs(),
                &[normalized_key],
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        );
        let foreign = crate::analyzer::packs_document::tests::CatalogWorkspace {
            project: project.clone(),
            language: Language::Rust,
            index: Some(std::sync::Arc::new(FactIndex {
                language: Language::Rust,
                ..fixture_index(root.path(), "")
            })),
            complete_symbol_index: true,
            definitions: vec![CodeUnit::new(
                ProjectFile::new(root.path(), "foreign.rs"),
                crate::analyzer::CodeUnitType::Function,
                "",
                "target",
            )],
        };
        let mut foreign_empty = foreign.clone();
        foreign_empty.definitions.clear();
        let cross_base = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([
                (
                    Language::Python,
                    AnalyzerDelegate::new(
                        crate::analyzer::packs_document::tests::CatalogWorkspace {
                            project: project.clone(),
                            language: Language::Python,
                            index: Some(std::sync::Arc::new(fixture_index(root.path(), ""))),
                            definitions: Vec::new(),
                            complete_symbol_index: true,
                        },
                    ),
                ),
                (Language::Rust, AnalyzerDelegate::new(foreign_empty)),
            ]),
        )));
        let cross_language = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([
                (
                    Language::Python,
                    AnalyzerDelegate::new(
                        crate::analyzer::packs_document::tests::CatalogWorkspace {
                            project: project.clone(),
                            language: Language::Python,
                            index: Some(std::sync::Arc::new(fixture_index(root.path(), ""))),
                            definitions: Vec::new(),
                            complete_symbol_index: true,
                        },
                    ),
                ),
                (Language::Rust, AnalyzerDelegate::new(foreign)),
            ]),
        )));
        let cross_normalized = WorkspaceAnalyzer::Multi(Box::new(MultiAnalyzer::new(
            std::collections::BTreeMap::from([
                (
                    Language::Python,
                    AnalyzerDelegate::new(
                        crate::analyzer::packs_document::tests::CatalogWorkspace {
                            project: project.clone(),
                            language: Language::Python,
                            index: Some(std::sync::Arc::new(fixture_index(root.path(), ""))),
                            definitions: Vec::new(),
                            complete_symbol_index: true,
                        },
                    ),
                ),
                (
                    Language::Rust,
                    AnalyzerDelegate::new(
                        crate::analyzer::packs_document::tests::CatalogWorkspace {
                            project: project.clone(),
                            language: Language::Rust,
                            index: Some(std::sync::Arc::new(FactIndex {
                                language: Language::Rust,
                                normalized: vec![CodeUnit::new(
                                    ProjectFile::new(root.path(), "foreign_normalized.rs"),
                                    crate::analyzer::CodeUnitType::Function,
                                    "",
                                    "target",
                                )],
                                ..fixture_index(root.path(), "")
                            })),
                            definitions: Vec::new(),
                            complete_symbol_index: true,
                        },
                    ),
                ),
            ]),
        )));
        let cross_normalized_question = LookupQuestion::certified_definition(
            CertifiedDefinitionKind::NormalizedTail,
            "target",
            [Language::Python, Language::Rust],
        );
        assert_ne!(
            certified_definition_answer_digest(cross_base.analyzer(), &cross_normalized_question),
            certified_definition_answer_digest(
                cross_normalized.analyzer(),
                &cross_normalized_question
            ),
            "normalized-tail missed an added definition in an existing foreign delegate"
        );
        for kind in [
            CertifiedDefinitionKind::Exact,
            CertifiedDefinitionKind::Identifier,
        ] {
            let question = LookupQuestion::CertifiedDefinition {
                kind,
                name: "target".into(),
                delegates: vec![Language::Python],
                normalization_version: None,
            };
            let digest = certified_definition_answer_digest(base.analyzer(), &question).unwrap();
            let changed = certified_definition_answer_digest(head.analyzer(), &question).unwrap();
            assert_ne!(
                digest, changed,
                "{kind:?} negative answer survived an added definition"
            );
            let key = ReadKey::lookup(
                LookupKind::CertifiedDefinitionAnswer,
                question.clone(),
                digest,
            );
            assert!(
                verify_read_set(
                    &base,
                    &ChangedFacts::between(&base, &base),
                    &inputs(),
                    std::slice::from_ref(&key),
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::new(),
                )
                .is_unchanged(),
                "{kind:?} unchanged certified read did not verify"
            );
            let verdict = verify_read_set(
                &head,
                &ChangedFacts::between(&base, &head),
                &inputs(),
                &[key],
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            );
            assert!(
                !verdict.is_unchanged(),
                "{kind:?} certified read was reused after an added definition"
            );
            assert!(
                certified_definition_answer_digest(cross_language.analyzer(), &question).is_none(),
                "{kind:?} must refuse a newly added delegate"
            );
            let cross_question = LookupQuestion::certified_definition(
                kind,
                "target",
                [Language::Python, Language::Rust],
            );
            assert_ne!(
                certified_definition_answer_digest(cross_base.analyzer(), &cross_question),
                certified_definition_answer_digest(cross_language.analyzer(), &cross_question),
                "{kind:?} missed an added definition in an existing foreign delegate"
            );
        }
    }

    #[test]
    #[hardwon("#8180: index verification invalidated unchanged entries of changed files")]
    fn changed_index_entries_compare_both_complete_sides() {
        let (_root, head) = workspace_fixture("def before():\n    pass\n");
        let entry = |name: &str, bytes: &[u8]| {
            (
                IndexFamily::DefinitionExact,
                Box::<[u8]>::from(name.as_bytes()),
                StableDigest::sha256(bytes),
            )
        };
        for (base, current, expected, complete) in [
            (
                Some(Some(vec![entry("same", b"row")])),
                Some(Some(vec![entry("same", b"row")])),
                vec![],
                true,
            ),
            (
                Some(Some(vec![entry("same", b"old")])),
                Some(Some(vec![entry("same", b"new")])),
                vec!["same"],
                true,
            ),
            (
                Some(Some(vec![entry("removed", b"row")])),
                Some(Some(vec![entry("added", b"row")])),
                vec!["removed", "added"],
                true,
            ),
            (
                None,
                Some(Some(vec![entry("added", b"row")])),
                vec!["added"],
                true,
            ),
            (
                Some(Some(vec![entry("removed", b"row")])),
                None,
                vec!["removed"],
                true,
            ),
            (
                Some(None),
                Some(Some(vec![entry("same", b"row")])),
                vec!["same"],
                false,
            ),
        ] {
            let mut changed = ChangedFacts::between(&head, &head);
            changed
                .delta
                .record_index_difference(Language::Python, "app.py", base, current);
            assert_eq!(
                changed.delta.keys,
                expected
                    .into_iter()
                    .map(|name| (IndexFamily::DefinitionExact, Box::from(name.as_bytes())))
                    .collect()
            );
            assert_eq!(changed.is_complete(), complete);
            assert_eq!(changed.changed_path_count(), 1);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12820: external selection successful memo fills lost failed probe admission"
    )]
    fn external_selection_replay_requires_replayable_current_answers() {
        use brokk_bifrost_core::analyzer::external_selection::{
            ExternalSelectionAuthority, ExternalSelectionQuestion, ExternalSelectionQuestionKind,
            SelectionRefused, SelectionRetry, VerifiedSelection,
        };
        use brokk_bifrost_core::analyzer::outer_request::OuterRequest;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct Authority<'a> {
            failure: Option<(
                &'a dyn crate::analyzer::IAnalyzer,
                crate::analyzer::QueryReadIncomplete,
            )>,
            complete: bool,
            verified: bool,
            only_replayable_gaps: bool,
            stale: bool,
            calls: AtomicUsize,
        }
        impl ExternalSelectionAuthority for Authority<'_> {
            fn basis(
                &self,
                _question: &brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion,
                _answer: [u8; 32],
            ) -> Option<brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis>
            {
                None
            }
            fn answer_under_basis(
                &self,
                _question: &brokk_bifrost_core::analyzer::external_selection::ExternalSelectionQuestion,
                _basis: &brokk_bifrost_core::analyzer::external_selection::JvmDependencyBasis,
            ) -> Option<[u8; 32]> {
                None
            }

            fn questions(&self) -> Vec<ExternalSelectionQuestion> {
                vec![ExternalSelectionQuestion {
                    kind: ExternalSelectionQuestionKind::Dependencies,
                    digest: [3; 32],
                    uncertified: false,
                }]
            }
            fn answer(
                &self,
                _: &OuterRequest,
                _: &ExternalSelectionQuestion,
                _: &SelectionRetry,
                _cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
            ) -> Result<Arc<VerifiedSelection>, SelectionRefused> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if let Some((analyzer, reason)) = &self.failure {
                    analyzer.record_query_incomplete(reason.clone());
                }
                if self.stale {
                    return Err(SelectionRefused::Stale);
                }
                Ok(Arc::new(VerifiedSelection {
                    question_digest: [3; 32],
                    answer_digest: [4; 32],
                    view_stamp: None,
                    complete: self.complete,
                    verified: self.verified,
                    certified: self.complete && self.verified,
                    only_replayable_gaps: self.only_replayable_gaps,
                    records: Arc::new(()),
                }))
            }
        }
        let (_root, head) = workspace_fixture("def before():\n    pass\n");
        let question = LookupQuestion::ExternalSelection {
            question_digest: [3; 32],
        };
        // (complete, verified, only replayable gaps, stale): a complete verified
        // answer replays; an incomplete one replays only when verified and every
        // gap is fixed for unchanged inputs, such as an unresolved coordinate.
        for (complete, verified, only_replayable_gaps, stale) in [
            (true, true, false, false),
            (false, true, false, false),
            (false, true, true, false),
            (false, false, true, false),
            (true, false, false, false),
            (true, true, false, true),
        ] {
            let authority = Authority {
                failure: None,
                complete,
                verified,
                only_replayable_gaps,
                stale,
                calls: AtomicUsize::new(0),
            };
            let mut memo = LookupMemo::new();
            let expected = (verified && (complete || only_replayable_gaps) && !stale)
                .then(|| StableDigest::from_array([4; 32]));
            for _ in 0..2 {
                assert_eq!(
                    memo.external_selection_answer(
                        head.analyzer(),
                        || vec![&authority],
                        &question,
                        &CancellationToken::default()
                    ),
                    LookupReplayAnswer::Answer(expected)
                );
            }
            assert_eq!(authority.calls.load(Ordering::SeqCst), 1);
            assert_ne!(expected, Some(StableDigest::from_array([5; 32])));
        }
        assert_eq!(
            LookupMemo::new().external_selection_answer(
                head.analyzer(),
                Vec::new,
                &question,
                &CancellationToken::default()
            ),
            LookupReplayAnswer::Answer(None)
        );
        for reason in [
            crate::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(
                "selection probe unavailable".into(),
            ),
            crate::analyzer::QueryReadIncomplete::StoreFailure(
                brokk_bifrost_store_api::error::StoreError::new("selection probe store failure"),
            ),
        ] {
            let authority = Authority {
                failure: Some((head.analyzer(), reason)),
                complete: true,
                verified: true,
                only_replayable_gaps: false,
                stale: false,
                calls: AtomicUsize::new(0),
            };
            let mut memo = LookupMemo::new();
            for attempt in 0..2 {
                let (answer, admissible) = with_quiet_read_verification(head.analyzer(), || {
                    memo.external_selection_answer(
                        head.analyzer(),
                        || vec![&authority],
                        &question,
                        &CancellationToken::default(),
                    )
                });
                assert!(admissible, "the outer probe must remain clean");
                assert_eq!(
                    answer,
                    LookupReplayAnswer::Unavailable,
                    "dirty external answer became clean on attempt {attempt}"
                );
            }
        }
    }

    #[test]
    fn icfg_provider_construction_preserves_a_retained_update_error() {
        use crate::analyzer::semantic::icfg::{IcfgProvider, WorkspaceIcfgProvider};
        use crate::analyzer::{AnalyzerQueryScope, ReadLedger};
        use std::sync::Arc;

        let analyzer = crate::analyzer::multi_analyzer::MultiAnalyzer::default().failed_update(
            std::io::Error::other("failed workspace update"),
            &std::collections::BTreeSet::new(),
        );
        let workspace = WorkspaceAnalyzer::Multi(Box::new(analyzer));
        let reads = Arc::new(ReadLedger::new());
        let _scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), Arc::clone(&reads));
        assert!(reads.store_failed(), "the consumer sees the retained error");
        let provider = WorkspaceIcfgProvider::new(&workspace);
        provider.behavior_identity();
        assert!(
            reads.store_failed(),
            "the consumer keeps the retained error"
        );
        assert!(
            reads.keys().iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::UnitDependencyDiscoveryEvidence,
                        ..
                    },
                    ..
                }
            )),
            "provider discovery still reaches the consumer"
        );
    }

    #[test]
    #[hardwon("#18358: ICFG discovery receipts must follow a carried read-attribution frame")]
    fn icfg_provider_replays_discovery_for_identity_and_exit_profile() {
        use crate::analyzer::semantic::icfg::{IcfgProvider, WorkspaceIcfgProvider};
        use crate::analyzer::semantic::ir::go_extraction_support_26::{
            capabilities, key, minimal_procedure,
        };
        use crate::analyzer::semantic::{
            ProcedureId, SemanticArtifact, SemanticBudget, SemanticRequest,
        };
        use crate::analyzer::{AnalyzerQueryScope, ReadLedger};
        use std::sync::Arc;

        let head = WorkspaceAnalyzer::Multi(Box::default());
        let evaluation =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default());
        let evaluation_scope = evaluation.install();
        let provider = WorkspaceIcfgProvider::new(&head);
        let selection =
            evaluation.selection_reads::<crate::analyzer::read_ledger::EvaluationSelectionReads>();
        let is_discovery = |key: &ReadKey| {
            matches!(
                key,
                ReadKey::Lookup {
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::DependencyDiscoveryEvidence,
                        ..
                    },
                    ..
                }
            )
        };
        assert!(
            !selection.keys().iter().any(is_discovery),
            "unused provider construction must not taint the evaluation selection"
        );
        let key = key();
        let artifact = Arc::new(
            SemanticArtifact::try_new(
                key.clone(),
                capabilities(&[]),
                vec![minimal_procedure(&key, ProcedureId::new(0), "test", 1)],
            )
            .unwrap(),
        );
        let procedure = artifact.procedure_handle(ProcedureId::new(0)).unwrap();
        let entry = procedure
            .point_handle(procedure.semantics().entry_point())
            .unwrap();
        let exit = procedure
            .point_handle(procedure.semantics().normal_exit_point())
            .unwrap();
        let capture = |run: &mut dyn FnMut()| {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(head.analyzer(), Arc::clone(&ledger));
            run();
            drop(scope);
            let keys = ledger.publishable_keys().expect("bounded provider reads");
            for language in [
                Language::Rust,
                Language::Python,
                Language::JavaScript,
                Language::TypeScript,
            ] {
                assert!(keys.iter().any(|key| matches!(key,
                    ReadKey::Lookup { kind: LookupKind::WorkspaceFact,
                        question: LookupQuestion::WorkspaceFact { family: WorkspaceFactFamily::UnitDependencyDiscoveryEvidence, language: found, subject: FactSubject::Whole }, .. } if *found == language
                )), "missing discovery receipt for {language:?}");
            }
            keys
        };
        let identity_reads = capture(&mut || {
            provider.behavior_identity();
        });
        assert!(
            !selection.keys().iter().any(is_discovery),
            "#18614: provider discovery belongs to units, not evaluation selection"
        );
        drop(evaluation_scope);
        let _construction_reads = capture(&mut || {
            WorkspaceIcfgProvider::new(&head);
        });
        let table = crate::analyzer::semantic::icfg::Phase1ClosureOwnershipBuilder::new(
            &head,
            crate::analyzer::semantic_model::SemanticModelInput::ModelFree,
        )
        .freeze(
            std::iter::empty(),
            std::iter::empty(),
            &mut SemanticBudget::default(),
        );
        let frozen = table.icfg_provider();
        let before_worker = frozen.discovery_replay_count();
        let _worker_reads = capture(&mut || {
            let carried = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
            std::thread::scope(|threads| {
                threads
                    .spawn(|| {
                        carried.run(|| {
                            assert!(head.analyzer().current_thread_read_ledger().is_none());
                            frozen.behavior_identity();
                            frozen.behavior_identity();
                        });
                    })
                    .join()
                    .expect("provider worker");
            });
        });
        assert_eq!(frozen.discovery_replay_count(), before_worker + 1);
        let _frozen_reads = capture(&mut || {
            frozen.behavior_identity();
        });
        assert_eq!(frozen.discovery_replay_count(), before_worker + 2);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let _exit_reads = capture(&mut || {
            provider
                .exit_profile(&entry, &exit, &mut request)
                .expect("exit profile");
        });
        let (_root, verify_head) = workspace_fixture("def caller():\n    pass\n");
        let verify = |keys: &[ReadKey]| {
            verify_read_set(
                &verify_head,
                &ChangedFacts::between(&verify_head, &verify_head),
                &inputs(),
                keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        };
        assert!(verify(&identity_reads));
        verify_head.retain_dependency_discovery_evidence(
            &[Language::Python],
            &crate::analyzer::semantic_model::DependencyDiscoveryOutcome::complete(Vec::new()),
        );
        assert!(!verify(&identity_reads));
    }

    #[test]
    fn discovery_evidence_capture_verifies_absent_present_and_changed() {
        use crate::analyzer::semantic_model::DependencyDiscoveryOutcome;
        use crate::analyzer::{AnalyzerQueryScope, ReadLedger};
        use std::sync::Arc;

        let (_root, head) = workspace_fixture("def caller():\n    pass\n");
        let capture = || {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(head.analyzer(), Arc::clone(&ledger));
            let evidence = head
                .analyzer()
                .dependency_discovery_evidence(Language::Python);
            drop(scope);
            let keys = ledger
                .publishable_keys()
                .expect("bounded discovery capture");
            assert!(keys.iter().any(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::WorkspaceFact,
                    question: LookupQuestion::WorkspaceFact {
                        family: WorkspaceFactFamily::DependencyDiscoveryEvidence,
                        language: Language::Python,
                        subject: FactSubject::Whole
                    },
                    ..
                }
            )));
            (evidence, keys)
        };
        let verify = |keys: &[ReadKey]| {
            verify_read_set(
                &head,
                &ChangedFacts::between(&head, &head),
                &inputs(),
                keys,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
            .is_unchanged()
        };
        let (absent, absent_reads) = capture();
        assert!(absent.is_none());
        assert!(verify(&absent_reads));
        let mut outcome = DependencyDiscoveryOutcome::complete(Vec::new());
        head.retain_dependency_discovery_evidence(&[Language::Python], &outcome);
        assert!(!verify(&absent_reads));
        let (present, present_reads) = capture();
        assert!(present.is_some());
        assert!(verify(&present_reads));
        // The call-transfer memo captures its fill and replays those reads on a
        // hit. The replay must carry this discovery dependency too.
        use crate::analyzer::usages::common::{
            QueryMemoOwner, capture_memo_reads, replay_memo_reads,
        };
        let (_, receipt) =
            capture_memo_reads(QueryMemoOwner::CallTransfer, head.analyzer(), || {
                head.analyzer()
                    .dependency_discovery_evidence(Language::Python)
            });
        let receipt = receipt.admitted().expect("discovery read is reusable");
        let replayed = Arc::new(ReadLedger::new());
        let scope = AnalyzerQueryScope::with_read_ledger(head.analyzer(), Arc::clone(&replayed));
        replay_memo_reads(&receipt, head.analyzer());
        drop(scope);
        assert_eq!(replayed.publishable_keys().unwrap(), present_reads);
        head.retain_dependency_discovery_evidence(&[Language::Python], &outcome);
        assert!(verify(&present_reads));
        outcome.complete = false;
        head.retain_dependency_discovery_evidence(&[Language::Python], &outcome);
        assert!(!verify(&present_reads));
        let (_, changed_reads) = capture();
        assert!(verify(&changed_reads));
        let mut conflicting = present_reads;
        conflicting.extend(changed_reads.clone());
        assert!(!verify(&conflicting));
        // A policy evaluation collects selection evidence without a unit
        // ledger; the read must reach it too.
        use crate::analyzer::read_ledger::EvaluationSelectionReads;
        use brokk_bifrost_core::analyzer::carried_context::EvaluationExecution;
        let evaluation = Arc::new(EvaluationExecution::default());
        let installed = evaluation.install();
        head.analyzer()
            .dependency_discovery_evidence(Language::Python);
        drop(installed);
        assert_eq!(
            evaluation
                .selection_reads::<EvaluationSelectionReads>()
                .keys(),
            changed_reads
                .into_iter()
                .filter(ReadKey::is_selection_authority)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_missing_external_selection_question_verifies_as_changed() {
        let (_root, head) = workspace_fixture("def before():\n    pass\n");
        let key = ReadKey::lookup(
            LookupKind::ExternalSelection,
            LookupQuestion::ExternalSelection {
                question_digest: [3; 32],
            },
            StableDigest::sha256(b"answer"),
        );
        let artifact = DerivedArtifactId::semantic_artifact(StableDigest::sha256(b"artifact"));
        let verdict = verify_read_set_for_artifact(
            artifact,
            &head,
            &ChangedFacts::between(&head, &head),
            &inputs(),
            std::slice::from_ref(&key),
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::new(),
        );
        let changed = verdict
            .changed()
            .expect("an unverifiable external selection must not verify as unchanged");
        assert_eq!(changed.key, key);
        assert_eq!(
            changed.reason,
            InvalidationReason::DependencyChanged {
                artifact,
                dependency: key.canonical_digest(),
            }
        );
    }

    #[test]
    fn summary_read_replay_is_independent_of_unit_order_and_multiplicity() {
        struct Answers(StableDigest);
        impl SummaryAnswers for Answers {
            fn summary_content(&self, _identity: StableDigest) -> Option<StableDigest> {
                Some(self.0)
            }
        }
        let (_base_root, base) = workspace_fixture("def target():\n    return 1\n");
        let recorded = StableDigest::sha256(b"return 1");
        for (source, current) in [
            ("def target():\n    return 1\n", recorded),
            (
                "def target():\n    return 2\n",
                StableDigest::sha256(b"return 2"),
            ),
        ] {
            let (_root, head) = workspace_fixture(source);
            let changed = ChangedFacts::between(&base, &head);
            let answers = Answers(current);
            for order in [[0, 0, 1], [0, 1, 0], [1, 0, 0]] {
                let mut shared = LookupMemo::new();
                for identity in order {
                    let keys = [ReadKey::Lookup {
                        kind: LookupKind::ProcedureSummary,
                        question: LookupQuestion::Summary {
                            identity: StableDigest::sha256([identity]),
                        },
                        digest: recorded,
                    }];
                    let replay = |memo: &mut LookupMemo| {
                        verify_read_set(
                            &head,
                            &changed,
                            &inputs(),
                            &keys,
                            LookupReplayLimits::default(),
                            &answers,
                            memo,
                        )
                    };
                    let independent = replay(&mut LookupMemo::new());
                    assert_eq!(independent.is_unchanged(), current == recorded);
                    assert_eq!(replay(&mut shared), independent, "unit order {order:?}");
                }
            }
        }
    }

    #[test]
    fn index_replay_requires_both_evidence_channels_for_changed_and_unchanged_heads() {
        let (base_root, base) = workspace_fixture("def before():\n    pass\n");
        let base_blobs = fact_indexes_by_language(&base)[&Language::Python]
            .analyzed_blobs()
            .expect("the fixture listing reads")
            .into_iter()
            .map(|(file, blob)| {
                (
                    Box::<str>::from(crate::path_utils::rel_path_string(&file)),
                    blob,
                )
            })
            .collect::<Vec<_>>();
        for (source, unchanged) in [
            ("def before():\n    pass\n", true),
            ("def after():\n    pass\n", false),
        ] {
            let (root, head) = workspace_fixture(source);
            let keys = [ReadKey::index(IndexFamily::DefinitionExact, b"before")];
            let replay = |facts: &ChangedFacts| {
                verify_read_set(
                    &head,
                    facts,
                    &inputs(),
                    &keys,
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::new(),
                )
            };
            let facts = ChangedFacts::between(&base, &head);
            assert_eq!(replay(&facts).is_unchanged(), unchanged);
            let committed = ChangedFacts::from_committed_tree(&head, &base_blobs, &|_| {
                Some(std::fs::read_to_string(base_root.path().join("app.py")).unwrap())
            });
            assert_eq!(replay(&committed), replay(&facts));
            // A negative probe cannot be licensed by either partial channel,
            // even when every available store row omits the requested name.
            let negative = [ReadKey::index(
                IndexFamily::DefinitionExact,
                b"not_yet_defined",
            )];
            let missing_language = workspace(root.path(), None);
            let mut missing_blob_index = fixture_index(root.path(), source);
            missing_blob_index.rows.clear();
            let missing_blob = workspace(root.path(), Some(missing_blob_index));
            for (incomplete_head, expected) in
                [(&missing_language, false), (&missing_blob, unchanged)]
            {
                let facts = ChangedFacts::between(&base, incomplete_head);
                let verdict = verify_read_set(
                    incomplete_head,
                    &facts,
                    &inputs(),
                    &negative,
                    LookupReplayLimits::default(),
                    &NoSummaryAnswers,
                    &mut LookupMemo::new(),
                );
                // Byte-identical blobs need no enumeration. A missing index
                // cannot prove even the file inventory, so it still widens.
                assert_eq!(verdict.is_unchanged(), expected, "{verdict:?}; {facts:?}");
                if !expected {
                    assert!(
                        matches!(
                            verdict.changed().map(|read| &read.reason),
                            Some(InvalidationReason::ContentIdentityEvidenceMissing { .. })
                        ),
                        "{verdict:?}"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon("#2445: non-source file reads always invalidated and absent paths missed additions")]
    fn persisted_non_source_reads_verify_content_and_absence_on_another_root() {
        let base_root = tempfile::tempdir().unwrap();
        let head_root = tempfile::tempdir().unwrap();
        let relative = "config/pyproject.toml";
        for root in [base_root.path(), head_root.path()] {
            std::fs::create_dir(root.join("config")).unwrap();
            std::fs::write(root.join(relative), b"[project]\nname='example'\n").unwrap();
            std::fs::write(root.join("Shared.cs"), "class Shared {}\n").unwrap();
        }
        let base_project = FilesystemProject::new(base_root.path()).unwrap();
        let base_file = base_project.file_by_rel_path(Path::new(relative)).unwrap();
        let blob = base_project.read_source_snapshot(&base_file).unwrap().oid();
        // The language identifies the authority that read the file, rather
        // than the configuration file's syntax (TOML).
        use brokk_bifrost_core::gitblob::ParseVariant;
        let source_file = base_project
            .file_by_rel_path(Path::new("Shared.cs"))
            .unwrap();
        let source_blob = base_project
            .read_source_snapshot(&source_file)
            .unwrap()
            .oid();
        let selected = ReadKey::file(
            Language::CSharp,
            "Shared.cs",
            source_blob,
            ParseVariant::Digest([7; 32]),
        );
        let reads = vec![
            selected.clone(),
            ReadKey::file(
                Language::Python,
                crate::path_utils::rel_path_string(&base_file),
                blob,
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            ),
            ReadKey::path_absent(Language::Python, "config/package.json"),
        ];
        // Verify the exact keys replayed by a warm detached memo after an edit.
        let recorder = crate::analyzer::MultiAnalyzer::default();
        let attribution = crate::analyzer::workspace_authority::memo_attribution(&recorder);
        let memo = crate::analyzer::workspace_authority::ReplayingMemo::new(());
        let cell = std::sync::OnceLock::new();
        let run = || {
            memo.read(&attribution, |_, capture| {
                Ok::<_, std::convert::Infallible>(Arc::clone(cell.get_or_init(|| {
                    Arc::new(capture.build(|| {
                        for key in &reads {
                            recorder.record_read(key.clone());
                        }
                    }))
                })))
            })
            .unwrap()
        };
        run();
        let (_, warm) = crate::analyzer::capture_query_reads(&recorder, || {
            run();
        });
        let saved = cell.get().unwrap().captured_reads();
        let expected: std::collections::HashSet<_> =
            saved.materialize_keys().iter().cloned().collect();
        let actual: std::collections::HashSet<_> = warm.unordered_keys().into_iter().collect();
        assert_eq!(actual, expected);
        assert_eq!(warm.channels(), saved.channels);
        let reads = warm.keys();
        assert_eq!(reads.len(), 3);
        let digest = StableDigest::sha256(b"non-source read verification");
        let key = PolicyUnitRowKey {
            policy_semantic_hash: digest.to_string(),
            family: "match".into(),
            partition: PolicyUnitPartitionRow::Whole,
            configuration_fingerprint: digest.to_string(),
            active_model_set_hash: digest.to_string(),
            engine_epoch: digest.to_string(),
        };
        let store = brokk_bifrost_store::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        store
            .publish_policy_units(vec![PolicyUnitRow {
                seed_parse_variant: None,
                key: key.clone(),
                product_kind: "rows".into(),
                peak_tracked_bytes: None,
                product: "{\"rows\":[]}".into(),
                product_read_bytes: 64,
                read_set_digest: *read_set_digest(&reads).digest().as_bytes(),
                reads: reads.clone(),
                snapshots: vec![[1; 32]],
            }])
            .unwrap();
        let loaded = store
            .policy_units_for_keys(&[key])
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(loaded.reads.len(), 3);
        let persisted_selected = loaded
            .reads
            .iter()
            .find(|key| **key == selected)
            .expect("persisted non-NULL variant round-trips");
        let head_with_variant = |variant| {
            WorkspaceAnalyzer::Empty(
                EmptyAnalyzer::new(Arc::new(FilesystemProject::new(head_root.path()).unwrap()))
                    .with_csharp_parse_variant_for_test(variant),
            )
        };
        let head = head_with_variant(ParseVariant::Digest([7; 32]));
        let base = WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(Arc::new(base_project)));
        let changed = ChangedFacts::between(&base, &head);
        let inputs = HeadInputs {
            models: digest,
            policy_semantic_hash: digest,
            policy_source: digest,
            configuration: digest,
            epoch: digest,
        };
        let verify = |head: &WorkspaceAnalyzer, key: &ReadKey| {
            verify_read_set_for_artifact(
                DerivedArtifactId::semantic_artifact(digest),
                head,
                &changed,
                &inputs,
                std::slice::from_ref(key),
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                &mut LookupMemo::new(),
            )
        };
        for key in &loaded.reads {
            assert_eq!(verify(&head, key), ReadVerdict::Unchanged, "{key:?}");
        }
        // Both comparisons use the decoded persisted row and the same source OID.
        assert_eq!(verify(&head, persisted_selected), ReadVerdict::Unchanged);
        let changed_variant_head = head_with_variant(ParseVariant::Digest([8; 32]));
        let variant_verdict = verify(&changed_variant_head, persisted_selected);
        assert_eq!(
            variant_verdict
                .changed()
                .expect("different selected decision")
                .key,
            *persisted_selected
        );
        std::fs::write(head_root.path().join("Shared.cs"), "class Changed {}\n").unwrap();
        std::fs::write(
            head_root.path().join(relative),
            "[project]\nname='changed'\n",
        )
        .unwrap();
        std::fs::write(head_root.path().join("config/package.json"), "{}").unwrap();
        for key in &loaded.reads {
            let verdict = verify(&head, key);
            assert_eq!(verdict.changed().expect("changed input").key, *key);
        }
    }
}

#[cfg(test)]
pub(crate) mod workspace_fact_test_support {
    use super::*;

    // These authorities depend on project snapshots and real syntax parsing,
    // independently of a language analyzer or semantic-pack registration.
    pub(crate) fn source_workspace(
        project: &crate::inline_project::BuiltInlineTestProject,
    ) -> WorkspaceAnalyzer {
        WorkspaceAnalyzer::Empty(crate::analyzer::workspace::EmptyAnalyzer::new(
            project.project_dyn(),
        ))
    }

    /// Exercise the verifier with field-slot certificates removed, so a broad
    /// companion certificate cannot mask a missing authority fact.
    pub(crate) fn verdict_without_field_slots(
        base: &WorkspaceAnalyzer,
        head: &WorkspaceAnalyzer,
        keys: &[ReadKey],
    ) -> ReadVerdict {
        let keys: Vec<_> = keys
            .iter()
            .filter(|key| {
                !matches!(
                    key,
                    ReadKey::Lookup {
                        question: LookupQuestion::WorkspaceFact {
                            family: WorkspaceFactFamily::FieldSlots,
                            ..
                        },
                        ..
                    }
                )
            })
            .cloned()
            .collect();
        assert!(
            !keys.is_empty(),
            "family certificate must survive the field-slot filter"
        );
        assert!(
            keys.iter().all(|key| matches!(
                key,
                ReadKey::Lookup {
                    kind: LookupKind::WorkspaceFact,
                    ..
                }
            )),
            "isolate authority replay: {keys:?}"
        );
        let zero = StableDigest::sha256(b"unused verifier inputs");
        verify_read_set(
            head,
            &ChangedFacts::between(base, head),
            &HeadInputs {
                models: zero,
                policy_semantic_hash: zero,
                policy_source: zero,
                configuration: zero,
                epoch: zero,
            },
            &keys,
            LookupReplayLimits::default(),
            &NoSummaryAnswers,
            &mut LookupMemo::default(),
        )
    }

    /// #19426: a scoped view's selected absence is not workspace absence.
    ///
    /// These fixtures build the production shape directly: a `FileSetProject`
    /// scoped from a live root, wrapped the way an analyzer wraps a project, so
    /// the scope and pin classification must survive both wrappers.
    mod scoped_path_absent {
        use super::*;
        use crate::analyzer::workspace::EmptyAnalyzer;
        use crate::analyzer::{FilesystemProject, Project};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, ProjectBuildAuthority, ProjectPathAbsence, ProjectViewStamp,
            SelectedPathAbsence, SharedWorkspaceFileListing, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::path_normalization::NormalizePath;
        use brokk_bifrost_test_macros::hardwon;
        use std::collections::BTreeSet;
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// A full build authority whose exact absence probes are counted.
        struct CountingFull {
            inner: FilesystemProject,
            probes: Arc<AtomicUsize>,
        }

        impl Project for CountingFull {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(rel_path)
            }
            fn probe_exact_path_absence(&self, rel_path: &Path) -> ProjectPathAbsence {
                self.probes.fetch_add(1, Ordering::SeqCst);
                self.inner.probe_exact_path_absence(rel_path)
            }
            fn view_stamp(&self) -> Option<ProjectViewStamp> {
                self.inner.view_stamp()
            }
        }

        /// An explicit source selection over a live root, with the wider
        /// authority kept observable.
        struct ScopedView {
            selected: FileSetProject,
            full: CountingFull,
            /// `false` models a subset that carries no full build authority.
            full_authority: bool,
            pinned: bool,
            /// A selected-view answer that replaces the subset's own, for the
            /// refusal and indeterminate cases.
            selected_answer: Option<SelectedPathAbsence>,
        }

        impl Project for ScopedView {
            fn root(&self) -> &Path {
                self.selected.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.selected.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.selected.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.selected.analyzable_files(language)
            }
            fn file_by_rel_path(&self, rel_path: &Path) -> Option<ProjectFile> {
                self.selected.file_by_rel_path(rel_path)
            }
            fn probe_selected_path_absence(&self, rel_path: &Path) -> SelectedPathAbsence {
                self.selected_answer
                    .unwrap_or_else(|| self.selected.probe_selected_path_absence(rel_path))
            }
            fn build_authority(&self) -> ProjectBuildAuthority<'_> {
                if self.full_authority {
                    ProjectBuildAuthority::Full {
                        project: &self.full,
                        inventory: None,
                    }
                } else {
                    ProjectBuildAuthority::Current
                }
            }
            fn is_live_sources_subset(&self) -> bool {
                self.selected.is_live_sources_subset()
            }
            fn is_pinned_view(&self) -> bool {
                self.pinned
            }
            fn view_stamp(&self) -> Option<ProjectViewStamp> {
                self.selected.view_stamp()
            }
        }

        fn scoped_view(root: &Path, selected: &[&str], probes: Arc<AtomicUsize>) -> ScopedView {
            let subset = FileSetProject::from_listing(
                root.to_path_buf(),
                selected.iter().map(PathBuf::from),
                vec![WorkspaceFileOmission {
                    directory_entries: None,
                    path: PathBuf::new(),
                    reason: WorkspaceFileOmissionReason::NotSelected,
                    link_target: None,
                    bounded: None,
                }],
            )
            .with_project_build(Arc::new(FilesystemProject::new(root).unwrap()))
            .with_live_sources_subset();
            ScopedView {
                selected: subset,
                full: CountingFull {
                    inner: FilesystemProject::new(root).unwrap(),
                    probes,
                },
                full_authority: true,
                pinned: false,
                selected_answer: None,
            }
        }

        fn head_of(project: Arc<dyn Project>) -> WorkspaceAnalyzer {
            WorkspaceAnalyzer::Empty(EmptyAnalyzer::new(project))
        }

        fn verify(head: &WorkspaceAnalyzer, key: &ReadKey, memo: &mut LookupMemo) -> KeyVerdict {
            let zero = StableDigest::sha256(b"unused verifier inputs");
            verify_read_key(
                DerivedArtifactId::semantic_artifact(zero),
                head,
                &ChangedFacts::between(head, head),
                &HeadInputs {
                    models: zero,
                    policy_semantic_hash: zero,
                    policy_source: zero,
                    configuration: zero,
                    epoch: zero,
                },
                key,
                LookupReplayLimits::default(),
                &NoSummaryAnswers,
                memo,
            )
        }

        fn fixture() -> (tempfile::TempDir, PathBuf, Arc<AtomicUsize>) {
            let temp = tempfile::tempdir().unwrap();
            // `FileSetProject` and `FilesystemProject` store the canonical
            // root. On macOS the temp root spells `/var/...` while
            // `canonicalize` yields `/private/var/...`, so spell every fixture
            // path through the canonical, normalized root. Normalize the
            // Windows verbatim spelling exactly as the project does.
            let root = temp.path().canonicalize().unwrap().normalize();
            std::fs::create_dir(root.join("src")).unwrap();
            std::fs::write(root.join("src/lib.rb"), "pub fn target() {}\n").unwrap();
            (temp, root, Arc::new(AtomicUsize::new(0)))
        }

        #[test]
        #[hardwon(
            "#19426: a scoped view's selected absence certified a present unselected file absent"
        )]
        fn present_unselected_path_refuses_and_true_absence_still_reuses() {
            let (_temp, root, probes) = fixture();
            let head = head_of(Arc::new(scoped_view(
                &root,
                &["src/lib.rb"],
                Arc::clone(&probes),
            )));
            let key = ReadKey::path_absent(Language::Ruby, "src/missing.rb");
            assert!(
                matches!(
                    verify(&head, &key, &mut LookupMemo::new()),
                    KeyVerdict::Unchanged
                ),
                "a path absent everywhere keeps its receipt"
            );
            assert_eq!(probes.load(Ordering::SeqCst), 1);

            // The subset still does not select it; only the wider authority
            // can see that the receipt no longer holds.
            std::fs::write(root.join("src/missing.rb"), "pub fn appeared() {}\n").unwrap();
            let verdict = verify(&head, &key, &mut LookupMemo::new());
            assert!(
                matches!(
                    verdict,
                    KeyVerdict::MissingEvidence(
                        InvalidationReason::ContentIdentityEvidenceMissing { .. }
                    )
                ),
                "a present unselected path must refuse: {verdict:?}"
            );
            assert_eq!(probes.load(Ordering::SeqCst), 2);
        }

        #[test]
        #[hardwon(
            "#19426: a repeated absent path would re-probe the full authority for every unit"
        )]
        fn full_authority_probe_is_paid_once_per_pass_and_never_shared_across_views() {
            let (_temp, root, probes) = fixture();
            let key = ReadKey::path_absent(Language::Ruby, "src/missing.rb");
            let first = head_of(Arc::new(scoped_view(
                &root,
                &["src/lib.rb"],
                Arc::clone(&probes),
            )));
            let mut memo = LookupMemo::new();
            // Three units of one pass name the same absent path.
            for _ in 0..3 {
                assert!(matches!(
                    verify(&first, &key, &mut memo),
                    KeyVerdict::Unchanged
                ));
            }
            assert_eq!(
                probes.load(Ordering::SeqCst),
                1,
                "one pass probes the full authority once"
            );

            // A second view of the same root has its own full authority, so it
            // is a different question.
            let second = head_of(Arc::new(scoped_view(
                &root,
                &["src/lib.rb"],
                Arc::clone(&probes),
            )));
            assert!(matches!(
                verify(&second, &key, &mut memo),
                KeyVerdict::Unchanged
            ));
            assert_eq!(
                probes.load(Ordering::SeqCst),
                2,
                "a memo entry never answers for another full authority"
            );

            // A fresh pass must observe the disk again.
            assert!(matches!(
                verify(&first, &key, &mut LookupMemo::new()),
                KeyVerdict::Unchanged
            ));
            assert_eq!(probes.load(Ordering::SeqCst), 3);

            // The production wrapper for a language configuration selection
            // cannot stamp itself, and must still share one probe per pass.
            let selected_files = [ProjectFile::new(root.clone(), "src/lib.rb")];
            let selected = Arc::new(
                crate::analyzer::workspace::SelectedConfigurationProject::captured(
                    crate::analyzer::project_read_facade::with_project_read_slot(Arc::new(
                        scoped_view(&root, &["src/lib.rb"], Arc::clone(&probes)),
                    )),
                    Language::Ruby,
                    Arc::new(Vec::new()),
                    &selected_files,
                ),
            );
            assert!(
                selected.view_stamp().is_none(),
                "the wrapper offers no generic view certification, so only the \
                 full authority's identity can key the memo"
            );
            let wrapped = head_of(selected);
            let mut memo = LookupMemo::new();
            for _ in 0..3 {
                assert!(matches!(
                    verify(&wrapped, &key, &mut memo),
                    KeyVerdict::Unchanged
                ));
            }
            assert_eq!(
                probes.load(Ordering::SeqCst),
                4,
                "a configuration-selected scoped view shares one probe per pass"
            );
        }

        #[test]
        #[hardwon("#19426: a scoped view without a full build authority proved absence alone")]
        fn subset_without_full_authority_refuses() {
            let (_temp, root, probes) = fixture();
            let mut view = scoped_view(&root, &["src/lib.rb"], Arc::clone(&probes));
            view.full_authority = false;
            let head = head_of(Arc::new(view));
            let verdict = verify(
                &head,
                &ReadKey::path_absent(Language::Ruby, "src/missing.rb"),
                &mut LookupMemo::new(),
            );
            assert!(
                matches!(verdict, KeyVerdict::MissingEvidence(_)),
                "no authority, no proof: {verdict:?}"
            );
            assert_eq!(probes.load(Ordering::SeqCst), 0);
        }

        #[test]
        #[hardwon("#19426: a denied or indeterminate selected observation replayed as absence")]
        fn denied_and_indeterminate_selected_absence_refuse() {
            for answer in [
                SelectedPathAbsence::Unavailable,
                SelectedPathAbsence::Unknown,
            ] {
                let (_temp, root, probes) = fixture();
                let mut view = scoped_view(&root, &["src/lib.rb"], Arc::clone(&probes));
                view.selected_answer = Some(answer);
                let head = head_of(Arc::new(view));
                let verdict = verify(
                    &head,
                    &ReadKey::path_absent(Language::Ruby, "src/missing.rb"),
                    &mut LookupMemo::new(),
                );
                assert!(
                    matches!(verdict, KeyVerdict::MissingEvidence(_)),
                    "{answer:?} must refuse: {verdict:?}"
                );
                assert_eq!(
                    probes.load(Ordering::SeqCst),
                    0,
                    "{answer:?} never reaches the wider authority"
                );
            }
        }

        #[test]
        #[hardwon("#19426: a pinned scoped view certified an unlisted path from the current disk")]
        fn pinned_scoped_view_refuses_without_consulting_live_disk() {
            let (_temp, root, probes) = fixture();
            std::fs::write(root.join("src/other.rb"), "pub fn other() {}\n").unwrap();
            let pinned_listing = SharedWorkspaceFileListing::new(
                Arc::new(BTreeSet::from([
                    ProjectFile::new(root.clone(), "src/lib.rb"),
                    ProjectFile::new(root.clone(), "src/retained.rb"),
                ])),
                Arc::new(Vec::new()),
            );
            let scoped = Arc::new(scoped_view(&root, &["src/lib.rb"], Arc::clone(&probes)));
            let head = head_of(
                crate::analyzer::project_read_facade::with_live_empty_pinned_sources(
                    scoped,
                    Ok(pinned_listing),
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                ),
            );

            // Unlisted by the frozen view, present on the disk behind it.
            let unlisted = verify(
                &head,
                &ReadKey::path_absent(Language::Ruby, "src/other.rb"),
                &mut LookupMemo::new(),
            );
            assert!(
                matches!(unlisted, KeyVerdict::MissingEvidence(_)),
                "a pinned subset cannot certify an unlisted path: {unlisted:?}"
            );

            // Retained by the frozen view, gone from the disk behind it.
            std::fs::remove_file(root.join("src/other.rb")).unwrap();
            let retained = verify(
                &head,
                &ReadKey::path_absent(Language::Ruby, "src/retained.rb"),
                &mut LookupMemo::new(),
            );
            assert!(
                matches!(retained, KeyVerdict::MissingEvidence(_)),
                "a pinned retained file is still present: {retained:?}"
            );
            assert_eq!(
                probes.load(Ordering::SeqCst),
                0,
                "a pinned view never asks the current disk"
            );
        }
    }
}
