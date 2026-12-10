//! Direct parent bindings owned by one selected hierarchy request.
//!
//! The hierarchy engine and its request-local answers live in
//! `brokk-bifrost-resolution`; the store keeps the identity-only owner
//! lookups that read the operation's context identities.
use super::*;

pub use crate::analyzer::resolution::jvm_implicit_root::jvm_intrinsic_parent;
pub use brokk_bifrost_resolution::operation::jvm::{
    JvmDescendantWalk, JvmDirectDescendantAnswer, JvmHierarchyQuery, JvmHierarchyReadReceipts,
};

impl SelectedResolutionOperation<'_, '_> {
    /// A resolved external identity's coordinate was read by the selected
    /// resolver. Expose that coordinate without attempting source-unit mapping.
    pub fn hierarchy_external_owner(
        &self,
        definition: SemanticId,
    ) -> Option<crate::analyzer::resolution::ExternalOwnerIdentity> {
        self.ready
            .context_identities
            .external_owner_identity(definition)
    }
}
