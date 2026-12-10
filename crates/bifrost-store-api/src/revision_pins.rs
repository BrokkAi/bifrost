//! SQL-free revision retention handle.
use brokk_bifrost_core::cache_leases::Lease;

/// Holds revisions against cache collection until dropped. Empty for an
/// ephemeral store, whose database no other process collects.
#[derive(Debug)]
#[must_use = "a pin that is dropped at once protects nothing"]
pub struct RevisionPin {
    _lease: Option<Lease>,
}

impl RevisionPin {
    /// Retain the lease until this pin drops. `None` denotes an ephemeral store.
    pub fn from_lease(lease: Option<Lease>) -> Self {
        Self { _lease: lease }
    }
}
