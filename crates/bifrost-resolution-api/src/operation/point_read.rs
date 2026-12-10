//! Opaque rows retained by request-owned point-read caches.
use crate::resolution::{ResolutionLookupSemanticRecipe, SelectedResolutionMountOrdinal};
use brokk_bifrost_store_api::error::Result;
use std::{any::Any, sync::Arc};

#[derive(Clone)]
pub struct PointReadRows {
    value: Arc<dyn Any + Send + Sync>,
    retained_bytes: usize,
}
impl PointReadRows {
    pub fn new(value: Arc<dyn Any + Send + Sync>, retained_bytes: usize) -> Self {
        Self {
            value,
            retained_bytes,
        }
    }
    pub fn downcast_ref<T: Any>(&self) -> Option<&T> {
        self.value.downcast_ref()
    }
    pub fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
}

/// Pure persisted point reads shared within one selected request.
#[doc(hidden)]
pub trait PointReadShare: Send + Sync {
    /// The rows another operation of this request read for `key`, or the rows
    /// `read` returns, published when the read is complete. `None` is `read`'s
    /// own `None` (cancelled) and publishes nothing.
    fn rows(
        &self,
        key: PointReadKey,
        read: &mut dyn FnMut() -> Result<Option<PointReadRows>>,
    ) -> Result<Option<PointReadRows>>;
}

/// What one shared point read asked. Mount ordinals and blob row ids mean
/// something only within one selection, so every key starts with the
/// selection's routing digest; the content OID guards a reused blob row id.
#[doc(hidden)]
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PointReadKey {
    pub routing: [u8; 32],
    pub read: PointRead,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum PointRead {
    ReferenceEvidence {
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        site: i64,
    },
    ReferenceSites {
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        keys: Vec<i64>,
    },
    /// Shared only while nothing staged can close or suppress a gap.
    ReferenceGaps {
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        keys: Vec<i64>,
    },
    ImportReferences {
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        name: Vec<u8>,
    },
    /// Shared only between operations with nothing staged: a staged epoch
    /// counts one operation's own commits and names no content.
    ImportBindings {
        scope: [u8; 32],
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        lookup: ResolutionLookupSemanticRecipe,
    },
}

impl PointReadKey {
    pub fn reference_evidence(
        routing: [u8; 32],
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        site: i64,
    ) -> Self {
        Self {
            routing,
            read: PointRead::ReferenceEvidence {
                mount,
                blob,
                oid,
                site,
            },
        }
    }

    pub fn reference_sites(
        routing: [u8; 32],
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        keys: Vec<i64>,
    ) -> Self {
        Self {
            routing,
            read: PointRead::ReferenceSites { blob, oid, keys },
        }
    }

    pub fn reference_gaps(
        routing: [u8; 32],
        mount: SelectedResolutionMountOrdinal,
        blob: i64,
        oid: brokk_bifrost_store_api::Oid,
        keys: Vec<i64>,
    ) -> Self {
        Self {
            routing,
            read: PointRead::ReferenceGaps {
                mount,
                blob,
                oid,
                keys,
            },
        }
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + match &self.read {
                PointRead::ReferenceEvidence { .. } => 0,
                PointRead::ReferenceSites { keys, .. } | PointRead::ReferenceGaps { keys, .. } => {
                    keys.capacity() * std::mem::size_of::<i64>()
                }
                PointRead::ImportReferences { name, .. } => name.capacity(),
                PointRead::ImportBindings { lookup, .. } => lookup.owned_bytes(),
            }
    }
}
