//! The query-owned read attribution the receiver proof needs from its host.
//! The store adapts its richer `SelectedAnalyzerServices` to this surface.

use brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal;
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    SelectedReceiverProofAnswer, SelectedReceiverProofQuestion,
};
use brokk_bifrost_store_api::error::Result;

/// A service unable to certify a read refuses retained receipt reuse.
#[doc(hidden)]
pub trait ReceiverProofServices: ReadReuseRefusal {
    /// Record one canonical source observation through the ordinary ledger.
    fn record_selected_receiver_proof(
        &self,
        question: &SelectedReceiverProofQuestion,
        answer: &SelectedReceiverProofAnswer,
    );

    fn capture_selected_receiver_proof(
        &self,
        read: &mut dyn FnMut() -> Result<()>,
    ) -> (
        Result<()>,
        Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
    );

    fn replay_selected_receiver_proof(
        &self,
        receipt: &(dyn std::any::Any + Send + Sync),
    ) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>;
}
