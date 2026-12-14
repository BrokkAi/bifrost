//! Shared conversion of native parent evidence to public hierarchy answers.
use crate::analyzer::resolution::ClassifiedSupertypeKind;
use crate::analyzer::store::resolution_operation::direct_supertypes::DirectSupertypeAnswer;
use crate::analyzer::store::resolution_operation::*;
use brokk_bifrost_core::analyzer::capabilities::{
    HierarchyAnswer, HierarchyOpenReason, PlatformInventoryMethod, UnreadMemberFamilyAncestor,
};
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_store_api::error::Result;
use brokk_bifrost_store_api::resolution::{ResolutionCompletion, ResolutionIncompleteReason};
use std::collections::HashMap;

/// Language rules for external roots and unread member inventories.
pub struct HierarchyConversionRules {
    pub intrinsic_provider: &'static str,
    pub intrinsic_root: fn(&str) -> Option<&'static str>,
    pub unread_inventory: fn(&str) -> Option<&'static [PlatformInventoryMethod]>,
}

pub struct MappedParent {
    pub kind: Option<ClassifiedSupertypeKind>,
    pub ordinal: u32,
    pub targets: Vec<CodeUnit>,
    pub unread: Vec<UnreadMemberFamilyAncestor>,
    pub intrinsic_root: Option<crate::analyzer::resolution::ExternalOwnerIdentity>,
    pub alternatives: usize,
    pub complete: bool,
}

pub fn stopped() -> HierarchyAnswer {
    HierarchyAnswer {
        open: vec![HierarchyOpenReason::MemberFamily(
            MemberFamilyReason::HierarchyTruncated,
        )],
        ..HierarchyAnswer::complete(Vec::new())
    }
}

pub fn convert(
    operation: &dyn SelectedOperation<'_>,
    raw: DirectSupertypeAnswer,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
    rules: &HierarchyConversionRules,
    normalize: impl FnOnce(&mut Vec<MappedParent>),
) -> Result<HierarchyAnswer> {
    Ok(convert_with_outcome(operation, raw, cancellation, session, rules, normalize)?.0)
}

/// Admission evidence for request-local hierarchy reuse.
#[derive(Default)]
pub struct HierarchyConversionOutcome {
    pub content_only: bool,
}

fn content_completion_is_admissible(
    identities: &crate::analyzer::resolution::SelectedContextIdentities,
    completion: &ResolutionCompletion,
) -> bool {
    match completion {
        ResolutionCompletion::Complete => true,
        ResolutionCompletion::Incomplete(reasons) => {
            reasons.iter().next().is_some()
                && reasons.iter().all(|reason| {
                    !reason.is_execution_stop()
                        && match reason {
                            ResolutionIncompleteReason::UnsupportedSemantic(id)
                            | ResolutionIncompleteReason::OpenBoundary { semantic: id, .. }
                            | ResolutionIncompleteReason::InconsistentPrecedence(id) => matches!(
                                identities.named_reason_determinism(*id),
                                Some(
                                    crate::analyzer::resolution::ReasonDeterminism::Snapshot { .. }
                                        | crate::analyzer::resolution::ReasonDeterminism::RequestPinned { .. }
                                )
                            ),
                            ResolutionIncompleteReason::StoredGap { origin, .. } => {
                                brokk_bifrost_core::analyzer::structural::resolution::gap_origin_is_deterministic(origin)
                            }
                            // A path identity cannot attest named determinism.
                            ResolutionIncompleteReason::CyclicExpansion(_)
                            | ResolutionIncompleteReason::UnmountedFile { .. }
                            | ResolutionIncompleteReason::OverlayFrontierUnknown(_)
                            | ResolutionIncompleteReason::InactiveCfgTarget(_)
                            | ResolutionIncompleteReason::ReceiverSubclassObligation(_)
                            | ResolutionIncompleteReason::Cancelled
                            | ResolutionIncompleteReason::CyclicPrefixDependency(_)
                            | ResolutionIncompleteReason::ProviderPublicationChanged(_)
                            | ResolutionIncompleteReason::ReceiverBudgetExhausted(_)
                            | ResolutionIncompleteReason::TimeBudgetExceeded(_)
                            | ResolutionIncompleteReason::RustUnownedReverseCaller(_)
                            | ResolutionIncompleteReason::Unclassified(_) => false,
                        }
                })
        }
    }
}

fn raw_evidence_is_admissible(
    identities: &crate::analyzer::resolution::SelectedContextIdentities,
    raw: &DirectSupertypeAnswer,
) -> bool {
    let valid = |completion: &ResolutionCompletion| {
        content_completion_is_admissible(identities, completion)
    };
    let backed = |completion: &ResolutionCompletion| {
        matches!(completion, ResolutionCompletion::Incomplete(_)) && valid(completion)
    };
    let raw_backed = backed(&raw.completion);
    valid(&raw.completion)
        && raw.parents.iter().all(|parent| {
            valid(&parent.completion)
                && !(parent.targets.is_empty()
                    && parent.completion == ResolutionCompletion::Complete)
                && (!(parent.targets.is_empty()
                    || parent.completion != ResolutionCompletion::Complete)
                    || raw_backed
                    || backed(&parent.completion))
        })
}

pub fn convert_with_outcome(
    operation: &dyn SelectedOperation<'_>,
    raw: DirectSupertypeAnswer,
    cancellation: &CancellationToken,
    session: &ResolutionSession,
    rules: &HierarchyConversionRules,
    normalize: impl FnOnce(&mut Vec<MappedParent>),
) -> Result<(HierarchyAnswer, HierarchyConversionOutcome)> {
    let mut outcome = HierarchyConversionOutcome::default();
    let valid = |completion: &ResolutionCompletion| {
        content_completion_is_admissible(operation.context_identities(), completion)
    };
    let backed = |completion: &ResolutionCompletion| {
        matches!(completion, ResolutionCompletion::Incomplete(_)) && valid(completion)
    };
    let raw_backed = backed(&raw.completion);
    let mut admissible = raw_evidence_is_admissible(operation.context_identities(), &raw);
    let mut answer = HierarchyAnswer::complete(Vec::new());
    if raw.completion != ResolutionCompletion::Complete {
        answer.open.extend(stopped().open);
    }
    let mut external = HashMap::new();
    let mut source = Vec::new();
    for target in raw.parents.iter().flat_map(|parent| &parent.targets) {
        if let Some(owner) = operation
            .context_identities()
            .external_owner_identity(*target)
        {
            external.insert(*target, owner);
        } else {
            source.push(*target);
        }
    }
    source.sort_unstable();
    source.dedup();
    let mut units = HashMap::new();
    let mut mapped_ids = std::collections::HashSet::new();
    if !source.is_empty() {
        match operation.selected_hierarchy_definition_units(&source, cancellation, session)? {
            SelectedNativeDefinitions::Ready(definitions) => {
                for (id, definition) in definitions {
                    mapped_ids.insert(id);
                    match definition {
                        SelectedNativeDefinition::Unit(unit) => {
                            units.insert(id, unit);
                        }
                        SelectedNativeDefinition::Intrinsic { canonical_name, .. } => {
                            external.insert(
                                id,
                                crate::analyzer::resolution::ExternalOwnerIdentity {
                                    provider_id: std::sync::Arc::from(rules.intrinsic_provider),
                                    owner_fqn: std::sync::Arc::from(canonical_name),
                                },
                            );
                        }
                        SelectedNativeDefinition::ExternalOwner { owner, .. } => {
                            external.insert(id, owner);
                        }
                        SelectedNativeDefinition::Lexical(_) => {
                            if !raw_backed
                                && !raw.parents.iter().any(|parent| {
                                    parent.targets.contains(&id) && backed(&parent.completion)
                                })
                            {
                                admissible = false;
                            }
                            answer.open.extend(stopped().open);
                        }
                    }
                }
            }
            SelectedNativeDefinitions::Cancelled | SelectedNativeDefinitions::Unavailable => {
                admissible = false;
                answer.open.extend(stopped().open);
            }
        }
    }
    admissible &= source.iter().all(|id| mapped_ids.contains(id));
    // The language normalizer can alter mapped parents. Keep their original
    // evidence so it cannot create a new unbacked truncation.
    let mut parent_evidence = HashMap::new();
    for parent in &raw.parents {
        parent_evidence
            .entry((parent.kind, parent.parent_ordinal))
            .and_modify(|all_backed| *all_backed &= backed(&parent.completion))
            .or_insert_with(|| backed(&parent.completion));
    }
    let mut parents = Vec::new();
    for parent in raw.parents {
        let selected_owner = (parent.targets.is_empty()
            && parent.kind != Some(ClassifiedSupertypeKind::ImplicitSuperclass))
        .then(|| {
            operation
                .context_identities()
                .jvm_external_provider_type_identity_for_reference(
                    crate::analyzer::resolution::ExternalOwnerLanguage::Jvm,
                    parent.reference,
                )
                .and_then(|identity| {
                    operation
                        .context_identities()
                        .external_owner_identity(identity)
                })
        })
        .flatten();
        let mut mapped = MappedParent {
            kind: parent.kind,
            ordinal: parent.parent_ordinal,
            targets: Vec::new(),
            unread: Vec::new(),
            intrinsic_root: None,
            alternatives: parent.targets.len(),
            complete: parent.completion == ResolutionCompletion::Complete,
        };
        for target in parent.targets {
            if let Some(unit) = units.get(&target) {
                mapped.targets.push(unit.clone());
            } else if let Some(owner) = external.get(&target) {
                if let Some(root) = (rules.intrinsic_root)(&owner.owner_fqn)
                    && owner.provider_id.as_ref() == rules.intrinsic_provider
                    && mapped.alternatives == 1
                    && mapped.complete
                {
                    mapped.intrinsic_root =
                        Some(crate::analyzer::resolution::ExternalOwnerIdentity {
                            provider_id: std::sync::Arc::from(rules.intrinsic_provider),
                            owner_fqn: std::sync::Arc::from(root),
                        });
                } else {
                    // External coordinates do not carry interface metadata.
                    // Keep the unread edge open rather than inventing a root.
                    mapped.unread.push(UnreadMemberFamilyAncestor {
                        name: owner.owner_fqn.to_string(),
                        inventory: (rules.unread_inventory)(&owner.owner_fqn),
                    });
                }
            } else {
                mapped.complete = false;
            }
        }
        if let Some(owner) = selected_owner {
            mapped.unread.push(UnreadMemberFamilyAncestor {
                name: owner.owner_fqn.to_string(),
                inventory: (rules.unread_inventory)(&owner.owner_fqn),
            });
        }
        parents.push(mapped);
    }
    normalize(&mut parents);
    parents.sort_by_key(|parent| {
        (
            match parent.kind {
                Some(
                    ClassifiedSupertypeKind::Superclass
                    | ClassifiedSupertypeKind::ImplicitSuperclass,
                ) => 0,
                _ => 1,
            },
            parent.ordinal,
        )
    });
    for parent in parents {
        if let Some(root) = parent.intrinsic_root {
            assert_eq!(root.provider_id.as_ref(), rules.intrinsic_provider);
            assert!(parent.complete && parent.alternatives == 1);
            assert!(parent.targets.is_empty());
            // The Java member-family query can nominate an intrinsic root as
            // unread. Ordinary direct-ancestor queries leave this empty.
            answer.open.extend(
                parent
                    .unread
                    .into_iter()
                    .map(HierarchyOpenReason::UnreadAncestor),
            );
            continue;
        }
        if parent.alternatives > 1 {
            answer.ambiguous.push(parent.targets);
            answer.open.push(HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::HierarchyAmbiguous,
            ));
        } else if parent.complete {
            answer.edges.extend(parent.targets);
        }
        if parent.alternatives == 0 || !parent.complete {
            admissible &= raw_backed
                || parent_evidence
                    .get(&(parent.kind, parent.ordinal))
                    .copied()
                    .unwrap_or(false);
            answer.open.extend(stopped().open);
        }
        answer.open.extend(
            parent
                .unread
                .into_iter()
                .map(HierarchyOpenReason::UnreadAncestor),
        );
    }
    outcome.content_only = admissible && !cancellation.is_cancelled();
    Ok((answer, outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::resolution::{ReasonDeterminism, SelectedContextIdentities};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18146: incomplete hierarchy stops must not become request memo hits"
    )]
    fn completion_admission_requires_audited_content_evidence() {
        let identities = SelectedContextIdentities::new();
        let named = |byte, determinism| {
            identities.named_semantic([byte; 32], "test", determinism, "evidence")
        };
        let request_pinned = named(
            1,
            ReasonDeterminism::RequestPinned {
                inputs: "selected rows",
            },
        );
        let visibility = identities.named_semantic(
            [6; 32],
            "java-import-declaration-visibility-open",
            ReasonDeterminism::RequestPinned {
                inputs: "selected visibility rows",
            },
            "evidence",
        );
        let snapshot = named(2, ReasonDeterminism::Snapshot { inputs: "snapshot" });
        let unaudited = identities.named_unaudited_semantic(
            [3; 32],
            brokk_bifrost_store_api::resolution::FrozenLabel::JvmAliasReadStopped,
            "evidence",
        );
        let request = named(
            4,
            ReasonDeterminism::Request {
                cause: "request state",
            },
        );
        let unnamed = identities.semantic([5; 32]);
        let evidence = |id| {
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(id)])
        };
        assert!(content_completion_is_admissible(
            &identities,
            &evidence(request_pinned)
        ));
        assert!(content_completion_is_admissible(
            &identities,
            &evidence(snapshot)
        ));
        assert!(content_completion_is_admissible(
            &identities,
            &evidence(visibility)
        ));
        for id in [unaudited, request, unnamed] {
            assert!(!content_completion_is_admissible(
                &identities,
                &evidence(id)
            ));
        }
        let boundary = |semantic| {
            ResolutionCompletion::incomplete([
            ResolutionIncompleteReason::OpenBoundary {
                semantic,
                status: brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus::ExternalDeclaredUnindexed,
                provenance: None,
            },
        ])
        };
        assert!(content_completion_is_admissible(
            &identities,
            &boundary(request_pinned)
        ));
        assert!(content_completion_is_admissible(
            &identities,
            &boundary(snapshot)
        ));
        for id in [unaudited, request, unnamed] {
            assert!(!content_completion_is_admissible(
                &identities,
                &boundary(id)
            ));
            assert!(!content_completion_is_admissible(
                &identities,
                &ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::InconsistentPrecedence(id),
                ])
            ));
        }
        assert!(content_completion_is_admissible(
            &identities,
            &ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::InconsistentPrecedence(request_pinned),
            ])
        ));
        assert!(!content_completion_is_admissible(
            &identities,
            &ResolutionCompletion::incomplete([ResolutionIncompleteReason::CyclicExpansion(
                identities.path([7; 32])
            ),])
        ));
        for stop in [
            ResolutionIncompleteReason::Cancelled,
            ResolutionIncompleteReason::ReceiverBudgetExhausted(request_pinned),
            ResolutionIncompleteReason::TimeBudgetExceeded(request_pinned),
        ] {
            assert!(!content_completion_is_admissible(
                &identities,
                &ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(request_pinned),
                    stop
                ])
            ));
        }
        let parent = |completion| {
            crate::analyzer::store::resolution_operation::direct_supertypes::DirectSupertype {
                kind: None,
                parent_ordinal: 0,
                reference: request_pinned,
                applied_arguments: None,
                targets: Vec::new(),
                completion,
            }
        };
        let raw = |parent_completion, raw_completion| DirectSupertypeAnswer {
            parents: vec![parent(parent_completion)],
            completion: raw_completion,
        };
        assert!(!raw_evidence_is_admissible(
            &identities,
            &raw(ResolutionCompletion::Complete, evidence(request_pinned))
        ));
        assert!(raw_evidence_is_admissible(
            &identities,
            &raw(evidence(request_pinned), ResolutionCompletion::Complete)
        ));
        assert!(!raw_evidence_is_admissible(
            &identities,
            &raw(
                ResolutionCompletion::incomplete([ResolutionIncompleteReason::Cancelled]),
                evidence(request_pinned)
            )
        ));
        assert!(
            !ReasonDeterminism::RequestPinned {
                inputs: "selected rows"
            }
            .is_snapshot()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20530: an unacquired-provider open parent was not content-only, so the ancestor memo redid resolution"
    )]
    fn unacquired_provider_parent_is_content_only() {
        let identities = SelectedContextIdentities::new();
        // The reason the hierarchy query mints for an outstanding
        // jvm-package-provider-unacquired obligation: same frozen label,
        // request-pinned over the selected provider inventory.
        let provider_reason = identities.named_semantic(
            [9; 32],
            "jvm-package-provider-unacquired",
            ReasonDeterminism::RequestPinned {
                inputs: "selected JVM package/provider inventory rows",
            },
            "Unacquired package provider for a.x.Base",
        );
        let target = identities.semantic([3; 32]);
        let parent =
            crate::analyzer::store::resolution_operation::direct_supertypes::DirectSupertype {
                kind: None,
                parent_ordinal: 0,
                reference: target,
                applied_arguments: None,
                targets: vec![target],
                completion: ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(provider_reason),
                ]),
            };
        let raw = DirectSupertypeAnswer {
            parents: vec![parent],
            completion: ResolutionCompletion::Complete,
        };
        assert!(
            raw_evidence_is_admissible(&identities, &raw),
            "single-target parent whose only gap is the unacquired provider must be content-only"
        );
        // The reference-keyed reason used before #20530 round 3 is not
        // classified and must stay inadmissible.
        let unclassified = identities.semantic([5; 32]);
        let parent =
            crate::analyzer::store::resolution_operation::direct_supertypes::DirectSupertype {
                kind: None,
                parent_ordinal: 0,
                reference: target,
                applied_arguments: None,
                targets: vec![target],
                completion: ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(unclassified),
                ]),
            };
        let raw = DirectSupertypeAnswer {
            parents: vec![parent],
            completion: ResolutionCompletion::Complete,
        };
        assert!(
            !raw_evidence_is_admissible(&identities, &raw),
            "reference-keyed reason must not be content-only"
        );
    }
}
