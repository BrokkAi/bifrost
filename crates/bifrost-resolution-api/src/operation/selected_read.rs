//! The recorded-read vocabulary a selected resolution operation shares with its
//! analyzer services: the dependency a read declares and the recorder that
//! captures and replays reads. Neither holds a connection; the store re-exports
//! them at `selected_read`.

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::gitblob::ParseVariant;
use brokk_bifrost_semantic::analyzer::semantic::derivation::{
    DerivationKindId, DerivationQuestion,
};
use brokk_bifrost_semantic::analyzer::semantic::read_ledger::{
    LookupQuestion, WorkspaceFactFamily,
};
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::error::StoreError;
use brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId;
use std::any::Any;
use std::sync::Arc;

type CapturedReceipt = Arc<dyn Any + Send + Sync>;
type SelectedReadError = StoreError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectedDependency {
    Derivation {
        kind: DerivationKindId,
        question: Box<DerivationQuestion>,
    },
    /// An observation of the selected inventory, never arbitrary raw bytes.
    /// The language's membership capability determines its recorded proof;
    /// without one, retain the legacy File/PathAbsent contract.
    Path {
        language: Language,
        rel_path: Box<str>,
        selected: Option<(Oid, ParseVariant)>,
    },
    /// Whether the path is selected for `language`, independently of content.
    Membership {
        language: Language,
        rel_path: Box<str>,
        selected: bool,
    },
    Scope {
        languages: Box<[Language]>,
    },
    WorkspaceFact {
        family: WorkspaceFactFamily,
        question: Box<LookupQuestion>,
        snapshot: WorkspaceSnapshotId,
        base_profile: [u8; 32],
    },
    /// A workspace fact whose digest the store already computed over the exact
    /// rows the query read. The recorded key is `Lookup WorkspaceFact` with
    /// that digest; verification asks the owning analyzer for the head digest,
    /// computed by the same store function (#13276).
    WorkspaceFactDigest {
        question: Box<LookupQuestion>,
        digest: brokk_bifrost_semantic::analyzer::semantic::ids::StableDigest,
    },
}

/// The analysis layer retains the complete ledger, including refusal channels.
pub trait SelectedReadRecording {
    /// Whether an outer read consumer is currently collecting a receipt.
    fn recording_active(&self) -> bool {
        true
    }
    fn capture(
        &self,
        work: &mut dyn FnMut() -> Result<(), SelectedReadError>,
    ) -> (Result<(), SelectedReadError>, CapturedReceipt);
    fn replay(&self, receipt: &(dyn Any + Send + Sync));
    fn reusable(&self, receipt: &(dyn Any + Send + Sync)) -> bool;
    fn receipt_bytes(&self, receipt: &(dyn Any + Send + Sync)) -> usize;
    fn failed(&self, error: &SelectedReadError, cancelled: bool);
    fn matches_frame(
        &self,
        owner: DerivationKindId,
        revision: &dyn Any,
        authority: &dyn Any,
        inventory: &dyn crate::inventory::SelectedMountInventory,
    ) -> bool;
}
#[derive(Clone, Copy)]
pub struct SelectedReadRecorder<'a> {
    #[doc(hidden)]
    pub recording: &'a dyn SelectedReadRecording,
}
impl<'a> SelectedReadRecorder<'a> {
    pub fn new(recording: &'a dyn SelectedReadRecording) -> Self {
        Self { recording }
    }
    pub fn same_owner(self, other: SelectedReadRecorder<'_>) -> bool {
        // Opaque receipts also depend on how the recorder dispatches.
        std::ptr::eq(self.recording, other.recording)
    }
}
