//! The engine side of query-owned worker transport. The store owns the worker
//! operations that carry these answers (`worker_transport`).

use super::ResolutionIdentityTranslation;

/// A checked answer must visit every identity when translating and preserve
/// its stable locators, verdicts and other non-identity fields.
#[doc(hidden)]
pub trait WorkerAnswer: Sized + Send {
    fn translate(self, translation: &impl ResolutionIdentityTranslation) -> Self;
}
