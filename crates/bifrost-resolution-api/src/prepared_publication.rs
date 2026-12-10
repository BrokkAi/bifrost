//! Opaque in-memory publication payloads. SQL encodings stay in the producing store.
use crate::store_api::SourcePublicationWitness;
use brokk_bifrost_core::gitblob::BlobKey;
use brokk_bifrost_store_api::csharp_compilation::CSharpUndecidedScan;
use brokk_bifrost_store_api::error::{Result, StoreError};
use brokk_bifrost_store_api::file_state::FileState;
use brokk_bifrost_store_api::snapshot::GenerationId;
use std::any::Any;
use std::sync::Arc;

type Payload = Box<dyn Any + Send + Sync>;

/// SQL-free metadata copied from a store-produced payload.
#[doc(hidden)]
#[derive(Debug)]
pub struct PreparedPublicationMetadata {
    pub key: BlobKey,
    pub generation: GenerationId,
    pub state: Arc<FileState>,
    pub logical_rows: usize,
    pub payload_bytes: usize,
    pub mutation_logical_rows: usize,
    pub mutation_payload_bytes: usize,
    pub fragment_count: usize,
}

impl PreparedPublicationMetadata {
    pub fn matches_envelope(&self, other: &Self) -> bool {
        self.key == other.key
            && self.generation == other.generation
            && Arc::ptr_eq(&self.state, &other.state)
            && self.logical_rows == other.logical_rows
            && self.payload_bytes == other.payload_bytes
            && self.mutation_logical_rows == other.mutation_logical_rows
            && self.mutation_payload_bytes == other.mutation_payload_bytes
            && self.fragment_count == other.fragment_count
    }
}

/// Store implementations supply fallible builders; consumers never see row buffers.
#[doc(hidden)]
pub struct PreparedParsedBlobBuilders {
    pub condition_symbols: fn(PreparedParsedBlob, Vec<String>) -> Result<PreparedParsedBlob>,
    pub undecided_scan: fn(PreparedParsedBlob, CSharpUndecidedScan) -> Result<PreparedParsedBlob>,
    pub preserve_sources:
        fn(PreparedParsedBlob, &[SourcePublicationWitness]) -> Result<PreparedAnalysisPublication>,
}

macro_rules! prepared_handle {
    ($name:ident $(, $extra:ident : $extra_type:ty)?) => {
        pub struct $name {
            payload: Payload,
            metadata: PreparedPublicationMetadata,
            $($extra: $extra_type,)?
        }
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).field("metadata", &self.metadata).finish_non_exhaustive()
            }
        }
        impl $name {
            /// Implementation boundary only. Recovery always checks the concrete payload type.
            #[doc(hidden)]
            pub fn from_store_payload(payload: Payload, metadata: PreparedPublicationMetadata $(, $extra: $extra_type)?) -> Self {
                Self { payload, metadata, $($extra,)? }
            }
            #[doc(hidden)]
            pub fn store_payload<T: Any>(&self) -> Result<&T> {
                self.payload.downcast_ref().ok_or_else(|| StoreError::corrupt("foreign prepared publication payload"))
            }
            #[doc(hidden)]
            pub fn into_store_payload<T: Any>(self) -> Result<T> {
                self.payload.downcast::<T>().map(|payload| *payload).map_err(|_| StoreError::corrupt("foreign prepared publication payload"))
            }
            #[doc(hidden)]
            pub fn metadata(&self) -> &PreparedPublicationMetadata { &self.metadata }
            pub fn key(&self) -> &BlobKey { &self.metadata.key }
            pub fn oid(&self) -> brokk_bifrost_store_api::Oid { self.metadata.key.oid }
            pub fn lang(&self) -> &str { &self.metadata.key.lang }
            pub fn generation(&self) -> GenerationId { self.metadata.generation }
            pub fn state(&self) -> &Arc<FileState> { &self.metadata.state }
            pub fn logical_rows(&self) -> usize { self.metadata.logical_rows }
            pub fn payload_bytes(&self) -> usize { self.metadata.payload_bytes }
            pub fn mutation_logical_rows(&self) -> usize { self.metadata.mutation_logical_rows }
            pub fn mutation_payload_bytes(&self) -> usize { self.metadata.mutation_payload_bytes }
            pub fn fragment_count(&self) -> usize { self.metadata.fragment_count }
        }
    };
}

prepared_handle!(PreparedParsedBlob, builders: &'static PreparedParsedBlobBuilders);
prepared_handle!(PreparedAnalysisPublication);

impl PreparedParsedBlob {
    pub fn with_condition_symbols(self, symbols: Vec<String>) -> Result<Self> {
        (self.builders.condition_symbols)(self, symbols)
    }
    pub fn with_undecided_scan(self, scan: CSharpUndecidedScan) -> Result<Self> {
        (self.builders.undecided_scan)(self, scan)
    }
    pub fn preserve_source_publications(
        self,
        sources: &[SourcePublicationWitness],
    ) -> Result<PreparedAnalysisPublication> {
        (self.builders.preserve_sources)(self, sources)
    }
}

#[derive(Debug)]
pub enum PreparedParsedBlobPreparation {
    Prepared(Box<PreparedParsedBlob>),
    Cancelled,
}
