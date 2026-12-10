//! The selected operation's JVM access-source memo. The policy itself is the
//! engine's `jvm_access_policy`.

use super::*;
use crate::analyzer::resolution::SelectedDeclarationAccessSource;
use crate::analyzer::resolution::jvm_access_policy::JvmAccessPolicy;
pub(super) use crate::analyzer::resolution::jvm_access_policy::boundary_access_decision;

// Both policy identities are stateless; canonicalize their Arc inside the
// selected operation so independently prepared file contexts can merge without
// relaxing the shared context's access-source correspondence requirement.
pub(super) type JvmAccessPolicyMemo = HashMap<SemanticId, Arc<JvmAccessPolicy>>;

impl SelectedResolutionOperation<'_, '_> {
    pub(super) fn jvm_declaration_access_source(
        &self,
        identity: SemanticId,
    ) -> Arc<dyn SelectedDeclarationAccessSource> {
        Arc::clone(
            self.jvm_access_policies
                .borrow_mut()
                .entry(identity)
                .or_insert_with(|| Arc::new(JvmAccessPolicy { identity })),
        ) as Arc<dyn SelectedDeclarationAccessSource>
    }
}
