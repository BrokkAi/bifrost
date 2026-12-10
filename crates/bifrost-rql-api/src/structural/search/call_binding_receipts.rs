use brokk_bifrost_analysis::analyzer::{ProjectFile, Range};
use std::sync::Arc;
/// Request-local split receipts from the call-bindings step. An absent value
/// means the route could not supply independently captured setup evidence.
pub type SplitCallBindingReceipt = (
    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
);

#[derive(Clone, Default)]
pub struct CallBindingReadReceipts {
    split: Arc<std::sync::Mutex<Option<SplitCallBindingReceipt>>>,
    isolated: Arc<
        std::sync::Mutex<Option<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt>>,
    >,
    rejected: Arc<std::sync::Mutex<Vec<(ProjectFile, Range)>>>,
}

impl std::fmt::Debug for CallBindingReadReceipts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallBindingReadReceipts")
            .finish_non_exhaustive()
    }
}

impl CallBindingReadReceipts {
    /// Consume the pair once execution has finished. None is a refusal, not
    /// evidence of complete setup or an empty request union.
    pub fn take(&self) -> Option<SplitCallBindingReceipt> {
        self.split
            .lock()
            .expect("call binding receipt sink poisoned")
            .take()
    }

    /// Full isolated binding-step receipt, captured after call-shape.
    pub fn take_isolated(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt> {
        self.isolated
            .lock()
            .expect("candidate receipt poisoned")
            .take()
    }

    pub fn take_rejected(&self) -> Vec<(ProjectFile, Range)> {
        std::mem::take(&mut *self.rejected.lock().expect("candidate proofs poisoned"))
    }

    #[doc(hidden)]
    pub fn reject(&self, file: ProjectFile, range: Range) {
        self.rejected
            .lock()
            .expect("candidate proofs poisoned")
            .push((file, range));
    }

    #[doc(hidden)]
    pub fn store_isolated(
        &self,
        receipt: brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    ) {
        *self.isolated.lock().expect("candidate receipt poisoned") = Some(receipt);
    }

    #[doc(hidden)]
    pub fn store(&self, receipts: Option<SplitCallBindingReceipt>) {
        *self
            .split
            .lock()
            .expect("call binding receipt sink poisoned") = receipts;
    }
}
