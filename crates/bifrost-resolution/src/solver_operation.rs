//! Concrete implementations of the selected-operation API's opaque capabilities.
use crate::operation::go::{ForwardCandidateArtifactPayload, SelectedNativeReferenceReadApi};
use crate::resolution::{FactResolutionOperation, ForwardCandidateArtifactCache};

impl ForwardCandidateArtifactPayload for ForwardCandidateArtifactCache {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
    fn reset_owner_expansions(&mut self) {
        ForwardCandidateArtifactCache::reset_owner_expansions(self);
    }
    #[cfg(any(test, feature = "test-support"))]
    fn cache_hit_count(&self) -> usize {
        ForwardCandidateArtifactCache::cache_hit_count(self)
    }
}

impl SelectedNativeReferenceReadApi for FactResolutionOperation<'_> {
    fn selected_callable_signature_result_counts(
        &mut self,
        definitions: &[crate::resolution::SemanticId],
    ) -> brokk_bifrost_store_api::error::Result<
        Option<crate::resolution::answer_dto::SelectedCallableSignatureResultCounts>,
    > {
        FactResolutionOperation::selected_callable_signature_result_counts(self, definitions)
    }
}

pub fn python_model_c3<T: Clone + Eq + std::hash::Hash>(
    root: &T,
    source: &mut impl crate::resolution::SupertypeSource<T>,
    step_limit: usize,
) -> std::result::Result<Vec<T>, crate::resolution::LinearizationFailure> {
    crate::resolution::linearize(
        root,
        source,
        &crate::resolution::python_hierarchy_policy::PYTHON_C3,
        step_limit,
    )
}

impl crate::operation::jvm::JvmForwardReadApi for FactResolutionOperation<'_> {
    fn resolve_reference_with_metrics(
        &mut self,
        reference: crate::resolution::SemanticId,
        metrics: &mut crate::resolution::ResolutionBatchMetrics,
    ) -> brokk_bifrost_store_api::error::Result<crate::resolution::answer_dto::FactResolutionAnswer>
    {
        FactResolutionOperation::resolve_reference_with_metrics(self, reference, metrics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::go::ForwardCandidateArtifactCacheHandle;

    #[derive(Default)]
    struct ForeignCache;
    impl ForwardCandidateArtifactPayload for ForeignCache {
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
        fn reset_owner_expansions(&mut self) {}
        fn cache_hit_count(&self) -> usize {
            7
        }
    }

    #[test]
    fn foreign_cache_is_rejected_without_replacing_its_payload() {
        let mut handle = ForwardCandidateArtifactCacheHandle::default();
        handle.get_or_insert_with(ForeignCache::default).unwrap();
        assert!(
            handle
                .get_or_insert_with(ForwardCandidateArtifactCache::default)
                .is_err()
        );
        assert_eq!(handle.cache_hit_count(), 7);
    }
}
