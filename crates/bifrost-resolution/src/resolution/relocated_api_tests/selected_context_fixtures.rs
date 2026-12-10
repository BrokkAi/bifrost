#[cfg(any(test, feature = "test-support"))]
pub trait SelectedContextFixtureBridges {
    fn add_package_bridges(&mut self, identities: &SelectedContextIdentities, bridges: &[SelectedPackageBridgeDescriptor], cancellation: &CancellationToken) -> StoreResult<bool>;
    fn add_go_import_bindings(&mut self, identities: &SelectedContextIdentities, bridges: &[SelectedGoImportBindingDescriptor], cancellation: &CancellationToken) -> StoreResult<bool>;
}
#[cfg(any(test, feature = "test-support"))]
impl SelectedContextFixtureBridges for SelectedContextOverlay {
    fn add_package_bridges(
        &mut self,
        identities: &SelectedContextIdentities,
        bridges: &[SelectedPackageBridgeDescriptor],
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        let session = ResolutionSession::unbounded();
        let mut additions = self.added_candidate_paths.to_vec();
        let mut shared = self.shared_semantic_identities.to_vec();
        for bridge in bridges {
            let Some(path) = bridge.compile(
                identities,
                &super::engine::PreloadedFragmentSource::new([], []),
                cancellation,
                &session,
            )?
            else {
                return Ok(false);
            };
            additions.push(path);
            shared.extend(bridge.shared_identities());
        }
        additions.sort_unstable_by_key(|entry| entry.0);
        for pair in additions.windows(2) {
            if pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1 {
                return Err(StoreError::new("conflicting selected package oracle paths"));
            }
        }
        additions.dedup_by_key(|entry| entry.0);
        shared.sort_unstable();
        shared.dedup();
        self.added_candidate_paths = additions.into_boxed_slice();
        self.shared_semantic_identities = shared.into_boxed_slice();
        Ok(!cancellation.is_cancelled())
    }

    fn add_go_import_bindings(
        &mut self,
        identities: &SelectedContextIdentities,
        bridges: &[SelectedGoImportBindingDescriptor],
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        let session = ResolutionSession::unbounded();
        let mut additions = self.added_candidate_paths.to_vec();
        let mut shared = self.shared_semantic_identities.to_vec();
        for bridge in bridges {
            let Some(path) = bridge.compile(
                identities,
                &super::engine::PreloadedFragmentSource::new([], []),
                cancellation,
                &session,
            )?
            else {
                return Ok(false);
            };
            additions.push(path);
            shared.extend(bridge.shared_identities());
        }
        additions.sort_unstable_by_key(|entry| entry.0);
        for pair in additions.windows(2) {
            if pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1 {
                return Err(StoreError::new(
                    "conflicting selected Go import oracle paths",
                ));
            }
        }
        additions.dedup_by_key(|entry| entry.0);
        shared.sort_unstable();
        shared.dedup();
        self.added_candidate_paths = additions.into_boxed_slice();
        self.shared_semantic_identities = shared.into_boxed_slice();
        Ok(!cancellation.is_cancelled())
    }

}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod go_global_support_1 {
    use crate::resolution::engine::PreloadedFragmentSource;

    use crate::resolution::fact_lowering::fixture_names::definition_node;
    use crate::resolution::fact_lowering::fixture_names::reference_node;
    use crate::resolution::fact_lowering::fixture_names::root_export_token;
    use crate::resolution::fact_lowering::fixture_names::root_import_anchor_semantic;
    use crate::resolution::fact_lowering::fixture_names::root_import_token;
    use crate::resolution::fact_lowering::fixture_names::root_reference_token;
    use crate::resolution::fact_lowering::fixture_names::scope_head_node;

    use crate::resolution::fact_lowering::lookup_semantic;
    use crate::resolution::fact_lowering::root_export_token_identity;
    use crate::resolution::fact_lowering::root_import_token_identity;

    use crate::resolution::selected_context::*;
    use crate::resolution::{BindingFragmentId, ResolutionCompletion};
    use crate::resolution::local_identity::SelectedResolutionMountOrdinal;

    use brokk_bifrost_core::analyzer::Language;

    use brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts;
    use brokk_bifrost_core::analyzer::resolution_facts::PositionedIdentifierFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionBinderKind;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionIdentifierRole;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNameId;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootExportFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportAnchor;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportDemandFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKind;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportKindFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootImportSegmentFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionRootReferenceFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeInheritance;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeKind;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteFact;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId;
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;

    use brokk_bifrost_core::analyzer::structural::resolution::HoistingClass;

    use std::cell::Cell;

    #[doc(hidden)]
    pub fn go_mount_context(ordinal: u32) -> SelectedResolutionMountContext {
        SelectedResolutionMountContext::new(
            SelectedResolutionMountOrdinal::new(ordinal),
            BindingFragmentId::for_test(ordinal.to_be_bytes()),
            Language::Go,
            Vec::new(),
            ResolutionCompletion::Complete,
        )
        .expect("a Go mount needs no Java placement")
    }
    /// The mount table one test operation selected.
    ///
    /// A context set is sparse, so a test hands the table it built over and
    /// asks for the count, the lookup, and the entries the set carries, rather
    /// than materializing one entry per selected mount.
    #[doc(hidden)]
    pub struct GoMountTable {
        mounts: Vec<SelectedResolutionMountContext>,
    }
    impl From<Vec<SelectedResolutionMountContext>> for GoMountTable {
        fn from(mounts: Vec<SelectedResolutionMountContext>) -> Self {
            Self { mounts }
        }
    }
    impl GoMountTable {
        #[doc(hidden)]
        pub fn lookup(
            &self,
        ) -> impl Fn(
            BindingFragmentId,
        ) -> StoreResult<Option<(SelectedResolutionMountOrdinal, Language)>>
        + '_ {
            |fragment| {
                Ok(self
                    .mounts
                    .iter()
                    .find(|mount| mount.fragment() == fragment)
                    .map(|mount| (mount.ordinal(), mount.semantic_language())))
            }
        }

        /// The entries a sparse context set keeps: a mount carries either a
        /// relation or inventory evidence, and nothing else earns an entry.
        #[doc(hidden)]
        pub fn carried(&self) -> Vec<SelectedResolutionMountContext> {
            self.mounts
                .iter()
                .filter(|mount| {
                    !mount.root_bridges.is_empty() || mount.root_reverse_inventory_completion != ResolutionCompletion::Complete
                })
                .cloned()
                .collect()
        }

        #[doc(hidden)]
        pub fn context(
            &self,
            sparse: Vec<SelectedResolutionMountContext>,
        ) -> StoreResult<SelectedResolutionContextSet> {
            SelectedResolutionContextSet::new(
                SelectedContextIdentities::new(),
                sparse,
                self.mounts.len(),
                &self.lookup(),
            )
        }
    }
}
