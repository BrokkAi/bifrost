//! Opaque selected-request cache storage shared by language operation APIs.
use brokk_bifrost_store_api::error::{Result, StoreError};

/// Operation-local cache storage supplied by the solver, retaining its original
/// budget accounting and authority checks. This API never interprets the payload.
pub trait ForwardCandidateArtifactPayload: std::any::Any {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
    fn reset_owner_expansions(&mut self);
    #[cfg(any(test, feature = "test-support"))]
    fn cache_hit_count(&self) -> usize {
        unimplemented!("test cache observation is unavailable")
    }
}

/// Lazily installed solver cache for repeated reads in one selected request.
#[derive(Default)]
pub struct ForwardCandidateArtifactCacheHandle {
    payload: Option<Box<dyn ForwardCandidateArtifactPayload>>,
}

impl ForwardCandidateArtifactCacheHandle {
    pub fn get_or_insert_with<T: ForwardCandidateArtifactPayload>(
        &mut self,
        create: impl FnOnce() -> T,
    ) -> Result<&mut T> {
        self.payload
            .get_or_insert_with(|| Box::new(create()))
            .as_any_mut()
            .downcast_mut::<T>()
            .ok_or_else(|| StoreError::new("forward candidate cache belongs to a different solver"))
    }

    pub fn reset_owner_expansions(&mut self) {
        if let Some(payload) = &mut self.payload {
            payload.reset_owner_expansions();
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cache_hit_count(&self) -> usize {
        self.payload
            .as_ref()
            .map_or(0, |payload| payload.cache_hit_count())
    }
}
