#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeSet;

    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_core::analyzer::resolution_facts::{
        BindingProjectionFact, BindingProjectionKind, FileResolutionFacts,
        PositionedIdentifierFact, ResolutionBinderFact, ResolutionBinderKind,
        ResolutionConstructionRequirementFact, ResolutionDeclarationVisibilityFact,
        ResolutionGapFact, ResolutionGapKind, ResolutionIdentifierRole, ResolutionImportRouteFact,
        ResolutionImportRouteKind, ResolutionImportRouteSegmentFact, ResolutionMemberAccess,
        ResolutionMemberKind, ResolutionMemberOwnerFact, ResolutionMemberQualifierCompatibility,
        ResolutionNameFact, ResolutionNameId, ResolutionNamespace, ResolutionPackageFact,
        ResolutionPackageSegmentFact, ResolutionScopeFact, ResolutionScopeId, ResolutionScopeKind,
        ResolutionSiteFact, ResolutionSiteKind, ResolutionSupertypeFact, ResolutionSupertypeKind,
        ResolutionTypeSlotFact, ResolutionTypeSlotId, ResolutionTypeSlotRole,
        ResolutionTypeTransferKind,
    };
    use brokk_bifrost_core::analyzer::structural::resolution::{DeclaredVisibility, HoistingClass};

    use super::*;
    use crate::resolution::model::{
        ResolutionIncompleteReason, TypeTransferRule, TypeTransferValueTransform,
    };
    use crate::resolution::test_support::{fragment, selected_transfer, semantic};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18729: base receiver intent wrapped cancellation as UnsupportedSemantic"
    )]
    fn base_intent_requires_all_route_arms_and_independent_inventory() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionCallableReceiverOrigin;
        let slot = semantic("base-slot");
        let reference = semantic("base-reference");
        let member_gap = semantic("member-gap");
        let metadata = super::super::FactReferenceSiteMetadata::new(
            ResolutionSiteId::new(1),
            ResolutionNamespace::TypeOrValue,
            ResolutionSiteKind::MemberReference,
            0,
            1,
            false,
            None,
            Some(ResolutionCallableReceiverOrigin::Super),
        );
        let mut read = DeferredBaseReceiverCandidatesRead {
            candidates: [ResolutionNamespace::Type, ResolutionNamespace::Value]
                .into_iter()
                .map(|namespace| DeferredBaseReceiverCandidate {
                    receiver_slot: slot,
                    source_reference: reference,
                    namespace,
                    metadata: Some(metadata),
                })
                .collect(),
            outcome: TypedFactReadOutcome::exhausted(ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(member_gap),
            ]))
            .with_inventory_evidence(TypedFactInventoryEvidence::Established(
                ResolutionCompletion::Complete,
            )),
        };
        let grammar = |row: &DeferredBaseReceiverCandidate| {
            row.metadata.is_some_and(|metadata| {
                metadata.receiver_origin() == Some(ResolutionCallableReceiverOrigin::Super)
            })
        };
        let intent = DeferredBaseReceiverIntentRead::Intent {
            receiver_slot: slot,
            source_reference: reference,
        };
        assert_eq!(read.unique_intent(slot, grammar), intent);
        read.candidates.reverse();
        assert_eq!(read.unique_intent(slot, grammar), intent);
        assert!(
            !matches!(read.outcome.evidence(), ResolutionCompletion::Complete),
            "locator selection must not retire member evidence"
        );
        read.candidates[1].source_reference = semantic("other-reference");
        assert!(matches!(
            read.unique_intent(slot, grammar),
            DeferredBaseReceiverIntentRead::Open { .. }
        ));
        read.candidates[1].source_reference = reference;
        read.candidates[1].receiver_slot = semantic("other-slot");
        assert!(matches!(
            read.unique_intent(slot, grammar),
            DeferredBaseReceiverIntentRead::Open { .. }
        ));
        read.candidates[1].receiver_slot = slot;
        assert!(matches!(
            read.unique_intent(slot, |row| row.namespace == ResolutionNamespace::Type),
            DeferredBaseReceiverIntentRead::Open { .. }
        ));
        read.outcome = TypedFactReadOutcome::exhausted(ResolutionCompletion::Complete);
        assert!(matches!(
            read.unique_intent(slot, grammar),
            DeferredBaseReceiverIntentRead::Open { .. }
        ));
        read.outcome = TypedFactReadOutcome::cancelled(ResolutionCompletion::Complete);
        let DeferredBaseReceiverIntentRead::Open { completion, .. } =
            read.unique_intent(slot, grammar)
        else {
            panic!("cancelled intent stays open")
        };
        assert_eq!(
            completion,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled])
        );
    }

    #[test]
    fn base_intent_default_and_decorators_do_not_read_candidates() {
        struct NoRead;
        impl DeferredBaseReceiverIntentReader for NoRead {
            fn candidates(
                &self,
                _: SemanticId,
                _: &CancellationToken,
            ) -> StoreResult<DeferredBaseReceiverCandidatesRead> {
                panic!("default base intent must not read selected facts")
            }
        }
        let source =
            super::super::fact_resolution::PreloadedFactResolutionService::from_lowered_fragments(
                [],
                [],
            );
        let profiled = super::super::seam_profile::SeamProfiled::observing(&source);
        let mounted = super::super::mounted::Mounted::at(
            &profiled,
            super::super::SelectedResolutionMountOrdinal::new(7),
        );
        let cancellation = CancellationToken::new();
        for source in [&source as &dyn SelectedTypedFactSource, &profiled, &mounted] {
            assert_eq!(
                source
                    .deferred_base_receiver_intent(SemanticId::local(7, 3), &NoRead, &cancellation)
                    .unwrap(),
                DeferredBaseReceiverIntentRead::NotProvided
            );
        }
    }

    #[test]
    fn transfer_stable_identity_is_distinct_from_directional_stream_order() {
        let owner = fragment("transfer-order-fragment");
        let mut rule_semantics = [semantic("transfer-rule-a"), semantic("transfer-rule-b")];
        rule_semantics.sort_unstable();
        let mut sources = [semantic("transfer-source-a"), semantic("transfer-source-b")];
        sources.sort_unstable();
        let mut targets = [semantic("transfer-target-a"), semantic("transfer-target-b")];
        targets.sort_unstable();
        assert_ne!(sources[0], targets[0]);
        assert_ne!(sources[1], targets[1]);

        let low_rule_high_access =
            selected_transfer(owner, rule_semantics[0], sources[1], targets[1]);
        let high_rule_low_access =
            selected_transfer(owner, rule_semantics[1], sources[0], targets[0]);

        let mut stable = vec![high_rule_low_access.clone(), low_rule_high_access.clone()];
        stable.sort_unstable_by_key(SelectedTypedRow::<LoweredTypeTransfer>::natural_identity);
        assert_eq!(
            stable
                .iter()
                .map(|row| row.row().rule().semantic())
                .collect::<Vec<_>>(),
            rule_semantics
        );

        let mut from_sources = vec![low_rule_high_access.clone(), high_rule_low_access.clone()];
        from_sources
            .sort_unstable_by_key(SelectedTypedRow::<LoweredTypeTransfer>::source_access_order);
        assert_eq!(
            from_sources
                .iter()
                .map(SelectedTypedRow::<LoweredTypeTransfer>::source_access_order)
                .collect::<Vec<_>>(),
            vec![
                (owner, sources[0], rule_semantics[1]),
                (owner, sources[1], rule_semantics[0]),
            ]
        );

        let mut to_targets = vec![low_rule_high_access, high_rule_low_access];
        to_targets
            .sort_unstable_by_key(SelectedTypedRow::<LoweredTypeTransfer>::target_access_order);
        assert_eq!(
            to_targets
                .iter()
                .map(SelectedTypedRow::<LoweredTypeTransfer>::target_access_order)
                .collect::<Vec<_>>(),
            vec![
                (owner, targets[0], rule_semantics[1]),
                (owner, targets[1], rule_semantics[0]),
            ]
        );
        assert_ne!(stable, from_sources);
        assert_ne!(stable, to_targets);
        assert_eq!(
            from_sources
                .iter()
                .map(SelectedTypedRow::<LoweredTypeTransfer>::natural_identity)
                .collect::<BTreeSet<_>>(),
            to_targets
                .iter()
                .map(SelectedTypedRow::<LoweredTypeTransfer>::natural_identity)
                .collect::<BTreeSet<_>>()
        );
    }
}
