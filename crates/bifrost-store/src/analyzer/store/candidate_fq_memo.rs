//! Candidate FQ identities reused across the relational batches of one outer
//! query (#8826). The store-api handle `CandidateFqMemo` is opaque; this module
//! defines the only state type that can fill it, so a caller cannot admit an
//! identity that a batch did not validate.
//!
//! One request can run many relational batches that select the same candidate
//! units, and each batch used to load the same `code_unit_fq_segments` rows
//! again. The memo keeps each validated identity for the rest of the outer
//! query. A hit needs all of these to agree with the candidate row that the
//! current batch selected:
//!
//! - The persisted publication witness. `blob_meta.publication_witness` is
//!   minted by trigger each time a blob row becomes complete, from a sequence
//!   that never repeats within one database lineage. The seal triggers on
//!   `code_unit_fq_segments` reject every change to the FQ rows of a complete
//!   blob except the cascade that deletes the blob, so an equal witness means
//!   unchanged FQ rows.
//! - The database lineage (`store_nonce`) and the language generation that the
//!   batch validated. The generation covers the FQ producer, because a
//!   language's epoch changes when its emitted identities do.
//! - The whole selected FQ header. Headers live on `code_units` and are not
//!   sealed, so a different header is a miss, not corruption.
//!
//! No entry records an absent, incomplete or cancelled identity, and nothing
//! outside the caller's outer query holds the memo.

use std::sync::Arc;
use std::sync::Mutex;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;

use super::selected_read_memo::ExactReadMemo;
use super::{
    BlobKey, CandidateRow, CandidateRowContainer, FqIdentityHeader, GenerationId, RelationalUnitFq,
    Result, StoreError, attach_complete_relational_fq, hydrate_candidate_rows,
};
use crate::analyzer::fq_name::SegmentKind;
use crate::hash::HashMap;

pub use brokk_bifrost_store_api::candidate_fq_memo::CandidateFqMemo;
#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_store_api::candidate_fq_memo::CandidateFqMemoCounts;
use brokk_bifrost_store_api::candidate_fq_memo::CandidateFqMemoState;

type CandidateKey = (BlobKey, i64);

struct CandidateFqEntry {
    store_nonce: [u8; 16],
    generation: GenerationId,
    witness: i64,
    header: Option<FqIdentityHeader>,
    segments: Vec<(SegmentKind, String)>,
}

impl CandidateFqEntry {
    fn matches(
        &self,
        store_nonce: &[u8; 16],
        generation: GenerationId,
        witness: i64,
        header: &Option<FqIdentityHeader>,
    ) -> bool {
        self.store_nonce == *store_nonce
            && self.generation == generation
            && self.witness == witness
            && self.header == *header
    }

    /// Estimated heap bytes, charged against the memo's byte cap.
    fn weight(&self, key: &CandidateKey) -> usize {
        let header = self.header.as_ref().map_or(0, |header| {
            header.exact_tail.len() + header.normalized_tail.as_ref().map_or(0, String::len)
        });
        let segments = self
            .segments
            .iter()
            .map(|(_, segment)| std::mem::size_of::<(SegmentKind, String)>() + segment.len())
            .sum::<usize>();
        std::mem::size_of::<CandidateKey>()
            + std::mem::size_of::<Self>()
            + key.0.lang.len()
            + header
            + segments
    }
}

/// The identities that a `CandidateFqMemo` holds. Only this module constructs
/// it and only completed batches admit entries.
struct StoreCandidateFqState {
    entries: Mutex<ExactReadMemo<CandidateKey, CandidateFqEntry>>,
    /// Set by `retire` before the entries are emptied. Checked under the
    /// `entries` lock, so a fill that races a retirement is either refused or
    /// emptied by it.
    closed: std::sync::atomic::AtomicBool,
    #[cfg(any(test, feature = "test-support"))]
    hits: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    hydrated_keys: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    peak_staged_entries: AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    peak_staged_bytes: AtomicUsize,
}

impl StoreCandidateFqState {
    fn new(caps: Option<(usize, usize)>) -> Self {
        let entries = match caps {
            Some((entry_cap, byte_cap)) => ExactReadMemo::with_caps(entry_cap, byte_cap),
            None => ExactReadMemo::default(),
        };
        Self {
            entries: Mutex::new(entries),
            closed: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, feature = "test-support"))]
            hits: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            hydrated_keys: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            peak_staged_entries: AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            peak_staged_bytes: AtomicUsize::new(0),
        }
    }
}

impl CandidateFqMemoState for StoreCandidateFqState {
    fn into_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    fn retire_entries(&self) {
        let old = {
            let mut entries = self.entries.lock().expect("candidate FQ memo poisoned");
            self.closed
                .store(true, std::sync::atomic::Ordering::Release);
            let empty = entries.empty_with_same_caps();
            std::mem::replace(&mut *entries, empty)
        };
        drop(old);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn counts_for_test(&self) -> CandidateFqMemoCounts {
        let entries = self.entries.lock().expect("candidate FQ memo poisoned");
        CandidateFqMemoCounts {
            hits: self.hits.load(Ordering::Relaxed),
            hydrated_keys: self.hydrated_keys.load(Ordering::Relaxed),
            peak_staged_entries: self.peak_staged_entries.load(Ordering::Relaxed),
            peak_staged_bytes: self.peak_staged_bytes.load(Ordering::Relaxed),
            refused_admissions: entries.bounded_counts().1,
            entries: entries.iter().count(),
            weighed_bytes: entries.weighed_bytes(),
            held_bytes: entries.iter().map(|(key, entry)| entry.weight(key)).sum(),
        }
    }
}

/// The memo's state as one relational batch sees it: the lineage that the
/// batch validated, and the identities it read, which join the memo only when
/// the batch completes. Without state (a retired memo, or one that another
/// state type owns) it serves nothing and admits nothing.
struct CandidateFqStage {
    state: Option<Arc<StoreCandidateFqState>>,
    store_nonce: [u8; 16],
    /// Bounded by the memo's own caps. One batch runs many statements, so
    /// past the caps a hydrated identity goes to its caller without being
    /// kept, and a later miss rereads it.
    staged: ExactReadMemo<CandidateKey, CandidateFqEntry>,
}

impl CandidateFqStage {
    fn begin(memo: &CandidateFqMemo, store_nonce: [u8; 16]) -> Self {
        let state = memo.get_or_init_store_state(StoreCandidateFqState::new);
        let staged = match &state {
            Some(state) => state
                .entries
                .lock()
                .expect("candidate FQ memo poisoned")
                .empty_with_same_caps(),
            None => ExactReadMemo::default(),
        };
        Self {
            state,
            store_nonce,
            staged,
        }
    }

    fn reusable_segments(
        &self,
        key: &CandidateKey,
        generation: GenerationId,
        witness: i64,
        header: &Option<FqIdentityHeader>,
    ) -> Option<Vec<(SegmentKind, String)>> {
        let state = self.state.as_ref()?;
        let segments = if let Some(entry) = self.staged.get(key) {
            entry
                .matches(&self.store_nonce, generation, witness, header)
                .then(|| entry.segments.clone())
        } else {
            let entries = state.entries.lock().expect("candidate FQ memo poisoned");
            entries
                .get(key)
                .filter(|entry| entry.matches(&self.store_nonce, generation, witness, header))
                .map(|entry| entry.segments.clone())
        };
        #[cfg(any(test, feature = "test-support"))]
        if segments.is_some() {
            state.hits.fetch_add(1, Ordering::Relaxed);
        }
        segments
    }

    /// Stage one identity that the batch read, replacing an earlier staged
    /// identity for the same key under the caps.
    fn stage(
        &mut self,
        key: CandidateKey,
        generation: GenerationId,
        witness: i64,
        header: Option<FqIdentityHeader>,
        segments: Vec<(SegmentKind, String)>,
    ) {
        if self.state.is_none() {
            return;
        }
        let entry = CandidateFqEntry {
            store_nonce: self.store_nonce,
            generation,
            witness,
            header,
            segments,
        };
        // A reread replaces the staged identity: the old one returns
        // its charge first, as in `finish`.
        let previous = self.staged.get(&key).map(|old| old.weight(&key));
        if let Some(old_bytes) = previous {
            self.staged.remove_weighed(&key, old_bytes);
        }
        let bytes = entry.weight(&key);
        self.staged.insert_bounded_weighed(key, entry, bytes);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(state) = &self.state {
            if previous.is_none() {
                state.hydrated_keys.fetch_add(1, Ordering::Relaxed);
            }
            state
                .peak_staged_entries
                .fetch_max(self.staged.len(), Ordering::Relaxed);
            state
                .peak_staged_bytes
                .fetch_max(self.staged.weighed_bytes(), Ordering::Relaxed);
        }
    }

    /// Admit the identities this batch read. Call only after the batch has
    /// completed without error or cancellation.
    fn finish(self) {
        let Some(state) = self.state else {
            return;
        };
        let mut entries = state.entries.lock().expect("candidate FQ memo poisoned");
        // A retired memo admits nothing, even through a detached handle.
        if state.closed.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        for (key, entry) in self.staged.into_entries() {
            // A newer identity for a held key replaces it under the caps: the
            // old entry returns its charge, and the new one is admitted or
            // refused like any other.
            if let Some(old_bytes) = entries.get(&key).map(|old| old.weight(&key)) {
                entries.remove_weighed(&key, old_bytes);
            }
            let bytes = entry.weight(&key);
            entries.insert_bounded_weighed(key, entry, bytes);
        }
    }
}

/// The memo as one relational batch sees it: the generations that the batch
/// validated, and the identities it read, which join the memo only when the
/// batch completes.
pub(super) struct CandidateFqBatch<'a> {
    stage: CandidateFqStage,
    generations: &'a HashMap<String, GenerationId>,
    pub(super) rust_placement_reads:
        std::collections::BTreeSet<crate::analyzer::semantic::read_ledger::ReadKey>,
    pub(super) rust_placement_overlay:
        Option<&'a super::rust_crates::declaration_placements::RustOverlayPlacementDelta>,
    rust_topology_roots: Option<CachedTopologyRoots>,
}

type CachedTopologyRoots =
    Option<std::sync::Arc<super::rust_crates::declaration_placements::SelectedTopologyRootIndex>>;

/// A candidate row the memo could not serve, waiting for its FQ segments.
struct Miss<T> {
    index: usize,
    witness: i64,
    generation: GenerationId,
    row: T,
}

/// A missed row after hydration, with the identity it adds to the batch.
struct Loaded<H> {
    index: usize,
    witness: i64,
    generation: GenerationId,
    key: CandidateKey,
    header: Option<FqIdentityHeader>,
    segments: Vec<(SegmentKind, String)>,
    row: H,
}

fn candidate_key(candidate: &CandidateRow) -> CandidateKey {
    (
        BlobKey {
            oid: candidate.blob_oid,
            lang: candidate.lang.clone(),
            variant: candidate.variant,
        },
        candidate.unit_key,
    )
}

impl<T: CandidateRowContainer> CandidateRowContainer for Miss<T> {
    type Hydrated = Loaded<T::Hydrated>;

    fn candidate(&self) -> &CandidateRow {
        self.row.candidate()
    }

    fn with_hydrated_fq(self, fq: Option<RelationalUnitFq>) -> Self::Hydrated {
        let candidate = self.row.candidate();
        let key = candidate_key(candidate);
        let header = candidate.fq.clone();
        let segments = fq
            .as_ref()
            .map(|fq| fq.segments.clone())
            .unwrap_or_default();
        Loaded {
            index: self.index,
            witness: self.witness,
            generation: self.generation,
            key,
            header,
            segments,
            row: self.row.with_hydrated_fq(fq),
        }
    }
}

impl<'a> CandidateFqBatch<'a> {
    /// Start the memo's view of one batch. Call on the batch transaction after
    /// `require_generation_map` has validated `generations`.
    pub(super) fn begin(
        tx: &Connection,
        memo: &'a CandidateFqMemo,
        generations: &'a HashMap<String, GenerationId>,
    ) -> Result<Self> {
        // Reopen keeps lineage; a versioned import from a still-live source
        // constructs a distinct namespace before publishing its destination.
        let store_nonce =
            brokk_bifrost_core::cache_db::publication_lineage::require_publication_nonce(tx)?;
        Ok(Self {
            stage: CandidateFqStage::begin(memo, store_nonce),
            generations,
            rust_placement_reads: Default::default(),
            rust_placement_overlay: None,
            rust_topology_roots: None,
        })
    }

    pub(super) fn with_rust_placement_overlay(
        mut self,
        overlay: Option<&'a super::rust_crates::declaration_placements::RustOverlayPlacementDelta>,
    ) -> Self {
        self.rust_placement_overlay = overlay;
        self
    }

    pub(super) fn rust_topology_roots(&mut self, tx: &Connection) -> Result<CachedTopologyRoots> {
        if let Some(cached) = &self.rust_topology_roots {
            return Ok(cached.clone());
        }
        let loaded = super::rust_crates::declaration_placements::selected_topology_roots(tx)?
            .map(std::sync::Arc::new);
        self.rust_topology_roots = Some(loaded.clone());
        Ok(loaded)
    }

    /// Hydrate candidate rows that this batch selected together with their
    /// `blob_meta.publication_witness`, in selection order.
    ///
    /// Selection and hydration run on the same connection and transaction,
    /// with no write by the batch between them. `UNIQUE(blob_oid, lang,
    /// parse_variant)` holds within that snapshot, so the tuple lookup in
    /// `hydrate_candidate_rows` reads the same blob row, and so the same
    /// publication, that the candidate statement selected.
    pub(super) fn hydrate<T: CandidateRowContainer>(
        &mut self,
        conn: &Connection,
        rows: Vec<(T, Option<i64>)>,
    ) -> Result<Vec<T::Hydrated>> {
        let mut hydrated = Vec::with_capacity(rows.len());
        let mut misses = Vec::new();
        for (index, (row, witness)) in rows.into_iter().enumerate() {
            let candidate = row.candidate();
            let key = candidate_key(candidate);
            let witness = match witness {
                Some(witness) if witness > 0 => witness,
                other => {
                    return Err(StoreError::new(format!(
                        "analyzer store selected complete candidate {key:?} with publication witness {other:?}"
                    )));
                }
            };
            let generation = *self.generations.get(&candidate.lang).unwrap_or_else(|| {
                panic!(
                    "relational candidate language {} has no validated generation",
                    candidate.lang
                )
            });
            match self
                .stage
                .reusable_segments(&key, generation, witness, &candidate.fq)
            {
                Some(segments) => {
                    let mut fq = candidate.fq.clone().map(RelationalUnitFq::from_header);
                    attach_complete_relational_fq(&mut fq, segments, &key)?;
                    hydrated.push(Some(row.with_hydrated_fq(fq)));
                }
                None => {
                    hydrated.push(None);
                    misses.push(Miss {
                        index,
                        witness,
                        generation,
                        row,
                    });
                }
            }
        }
        if !misses.is_empty() {
            let loaded = hydrate_candidate_rows(conn, misses, None)?
                .expect("hydration without a cancellation token completes");
            for loaded in loaded {
                self.stage.stage(
                    loaded.key,
                    loaded.generation,
                    loaded.witness,
                    loaded.header,
                    loaded.segments,
                );
                hydrated[loaded.index] = Some(loaded.row);
            }
        }
        Ok(hydrated
            .into_iter()
            .map(|row| row.expect("every selected candidate is hydrated"))
            .collect())
    }

    /// Admit the identities this batch read. Call only after the batch has
    /// completed without error or cancellation.
    pub(super) fn finish(self) {
        self.stage.finish();
    }
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_core::domain_memo::SelfCertifying;
    use brokk_bifrost_test_macros::hardwon;

    use super::*;

    struct ForeignState;

    impl CandidateFqMemoState for ForeignState {
        fn into_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
            self
        }

        fn retire_entries(&self) {}
    }

    fn key() -> CandidateKey {
        (BlobKey::unvaried(git2::Oid::zero(), "rust"), 1)
    }

    fn stage_one(memo: &CandidateFqMemo) -> CandidateFqStage {
        let mut stage = CandidateFqStage::begin(memo, [7; 16]);
        stage.stage(
            key(),
            GenerationId(1),
            5,
            None,
            vec![(SegmentKind::Type, "A".to_owned())],
        );
        stage
    }

    fn served(memo: &CandidateFqMemo) -> Option<Vec<(SegmentKind, String)>> {
        CandidateFqStage::begin(memo, [7; 16]).reusable_segments(&key(), GenerationId(1), 5, &None)
    }

    #[hardwon(
        "#15556: the memo handle was public state, so a caller could commit identities no batch validated"
    )]
    #[test]
    fn a_memo_owned_by_a_foreign_state_neither_serves_nor_admits() {
        let memo = CandidateFqMemo::default();
        assert!(memo.get_or_init_store_state(|_| ForeignState).is_some());
        assert!(
            memo.get_or_init_store_state(StoreCandidateFqState::new)
                .is_none()
        );
        stage_one(&memo).finish();
        assert_eq!(served(&memo), None);
        assert_eq!(memo.counts_for_test(), CandidateFqMemoCounts::default());
    }

    #[hardwon(
        "#15556: a memo retired before its first query must still admit nothing and serve nothing"
    )]
    #[test]
    fn a_memo_retired_before_its_first_query_admits_nothing() {
        let memo = CandidateFqMemo::default();
        memo.retire();
        stage_one(&memo).finish();
        assert_eq!(served(&memo), None);
        assert_eq!(memo.counts_for_test().entries, 0);
    }

    #[test]
    fn a_completed_batch_admits_and_retirement_empties() {
        let memo = CandidateFqMemo::default();
        stage_one(&memo).finish();
        assert_eq!(
            served(&memo),
            Some(vec![(SegmentKind::Type, "A".to_owned())])
        );
        assert_eq!(memo.counts_for_test().entries, 1);
        let straggler = stage_one(&memo);
        memo.retire();
        straggler.finish();
        assert_eq!(memo.counts_for_test().entries, 0);
        assert_eq!(served(&memo), None);
    }
}
