use super::ids::StableDigest;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use serde::{Deserialize, Serialize};
use std::hash::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DerivationKindId(pub &'static str);

/// A selected revision authority; overlays and staged selections cannot publish.
pub trait DerivationAuthority: Clone + Eq + Hash + Send + Sync + RetainedBytes + 'static {
    fn retention_refusal(&self) -> Option<NotReusableCause>;
}
/// Opaque proof of a selected reader and snapshot. Unestablished tokens cannot hit a verification memo.
pub trait DerivationRevision: Clone + Eq + Hash + Send + Sync + RetainedBytes + 'static {
    fn is_established(&self) -> bool;
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DerivationQuestion {
    pub language: Option<Language>,
    pub subject: Option<[u8; 32]>,
    pub rel_path: Option<Box<str>>,
    pub name: Option<Box<str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputIdentity(pub StableDigest);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotReusableCause {
    Cancelled,
    LimitReached,
    UnattributedRead,
    ExecutionDependent,
    /// A counted execution dependence caused only by refusal of read reuse.
    RefusedRead,
    InvalidDependencyEvidence,
    ChildNotReusable,
    OverlayAuthority,
    UnprovedStage,
    UnestablishedBinding,
}

#[cfg(feature = "test-support")]
impl DerivationAuthority for u64 {
    fn retention_refusal(&self) -> Option<NotReusableCause> {
        (!self.is_multiple_of(2)).then_some(NotReusableCause::OverlayAuthority)
    }
}
#[cfg(feature = "test-support")]
impl DerivationRevision for u64 {
    fn is_established(&self) -> bool {
        *self != u64::MAX
    }
}
