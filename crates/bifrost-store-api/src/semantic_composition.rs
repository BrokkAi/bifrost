#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SemanticOverlayBuildIdentity(pub [u8; 32]);
impl RetainedBytes for SemanticOverlayBuildIdentity {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of_val(self)
    }
}
use crate::cache_budget::RetainedBytes;

/// The search-candidate stream of one build, and of the JVM reader binding it
/// read through when a real request owner contributed rows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SearchCandidateKey {
    pub realm: Option<String>,
    pub build: SemanticOverlayBuildIdentity,
    pub jvm_binding: Option<crate::model_catalog::ReaderBinding>,
}

impl RetainedBytes for SearchCandidateKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.realm.as_ref().map_or(0, |value| {
                brokk_bifrost_core::allocation_size::allocation_size(value.capacity())
            })
    }
}
