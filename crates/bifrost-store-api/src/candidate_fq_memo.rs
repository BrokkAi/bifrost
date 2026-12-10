//! Sealed handle for the candidate FQ identities reused across the relational
//! batches of one outer query (#8826).
//!
//! The analyzer owns one [`CandidateFqMemo`] per outer query scope and passes
//! it to each relational store read. The handle is opaque: the validated
//! identities, their caps and the validation that certifies every hit
//! (publication witness, database lineage, language generation and the whole
//! FQ header; see `brokk-bifrost-store`) live in a state type that only the
//! store defines. No other crate can put an identity into the memo, because
//! the only entry point is [`CandidateFqMemo::get_or_init_store_state`], which
//! hands back the state only to the type that first initialised it.

use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

/// Test view of a memo's work.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CandidateFqMemoCounts {
    /// Candidate rows served without reading FQ segments.
    pub hits: usize,
    /// Candidate keys whose FQ segments a batch read. A key that its batch
    /// could not stage under the caps counts again when it is reread.
    pub hydrated_keys: usize,
    /// The most entries one batch held staged at once.
    pub peak_staged_entries: usize,
    /// The most bytes one batch held staged at once.
    pub peak_staged_bytes: usize,
    /// Admissions refused by the entry or byte cap.
    pub refused_admissions: usize,
    /// Entries currently held.
    pub entries: usize,
    /// Bytes charged against the byte cap.
    pub weighed_bytes: usize,
    /// The estimate recomputed from the entries held now.
    pub held_bytes: usize,
}

/// The concrete memo state behind a [`CandidateFqMemo`]. Implemented by the
/// store only; the memo never reads through this trait except to retire it.
#[doc(hidden)]
pub trait CandidateFqMemoState: Any + Send + Sync {
    /// Upcast for the downcast in [`CandidateFqMemo::get_or_init_store_state`].
    fn into_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;

    /// Drop every held identity. Called after the memo is marked closed.
    fn retire_entries(&self);

    /// Counters for tests. A state that keeps none reports zeros.
    #[cfg(any(test, feature = "test-support"))]
    fn counts_for_test(&self) -> CandidateFqMemoCounts {
        CandidateFqMemoCounts::default()
    }
}

/// Validated candidate FQ identities for one outer query. The analyzer owns one
/// per outer query scope and passes it to each relational store read.
pub struct CandidateFqMemo {
    closed: AtomicBool,
    #[cfg(any(test, feature = "test-support"))]
    caps: Option<(usize, usize)>,
    state: OnceLock<Arc<dyn CandidateFqMemoState>>,
}

impl Default for CandidateFqMemo {
    fn default() -> Self {
        Self {
            closed: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-support"))]
            caps: None,
            state: OnceLock::new(),
        }
    }
}

// Every hit is validated against the candidate row the batch selected by the
// store's state type (see the module comment), so this memo is certifying by
// construction.
impl brokk_bifrost_core::domain_memo::SelfCertifying for CandidateFqMemo {
    fn retire(&self) {
        // The flag goes first: a batch that admits identities checks it under
        // the state's own lock, so a fill either sees the flag or is emptied by
        // `retire_entries`.
        self.closed.store(true, Ordering::SeqCst);
        if let Some(state) = self.state.get() {
            state.retire_entries();
        }
    }
}
brokk_bifrost_core::self_certifying_domain_memo!(CandidateFqMemo);

impl CandidateFqMemo {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn with_caps_for_test(entry_cap: usize, byte_cap: usize) -> Self {
        Self {
            caps: Some((entry_cap, byte_cap)),
            ..Self::default()
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn counts_for_test(&self) -> CandidateFqMemoCounts {
        self.state
            .get()
            .map_or_else(CandidateFqMemoCounts::default, |state| {
                state.counts_for_test()
            })
    }

    /// Whether the memo has been retired. A retired memo admits nothing.
    #[doc(hidden)]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// The memo's state as type `S`, created by `init` on first use. `init`
    /// receives the entry and byte caps requested for tests, if any.
    ///
    /// `None` when the memo is retired, or when a different state type already
    /// owns it: the caller then reads without the memo.
    #[doc(hidden)]
    pub fn get_or_init_store_state<S: CandidateFqMemoState>(
        &self,
        init: impl FnOnce(Option<(usize, usize)>) -> S,
    ) -> Option<Arc<S>> {
        if self.is_closed() {
            return None;
        }
        #[cfg(any(test, feature = "test-support"))]
        let caps = self.caps;
        #[cfg(not(any(test, feature = "test-support")))]
        let caps = None;
        let state = self.state.get_or_init(|| Arc::new(init(caps)));
        if self.is_closed() {
            state.retire_entries();
            return None;
        }
        Arc::clone(state).into_any_arc().downcast::<S>().ok()
    }
}
