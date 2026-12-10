//! The implicit JVM root superclass edge: language-defined, with a fixed
//! complete member inventory unless a selected source declaration shadows it.

use super::{
    ClassifiedSupertypeKind, ResolutionCompletion, ResolutionIncompleteReason,
    SelectedContextIdentities, SemanticId, SupertypeClassification, classify_supertype_kind,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSupertypeKind;
use brokk_bifrost_store_api::error::Result;

/// Each JVM producer publishes ImplicitSuperclass only for its language-defined root.
pub fn jvm_intrinsic_parent(
    language: brokk_bifrost_core::analyzer::model::Language,
    kind: Option<ResolutionSupertypeKind>,
) -> Option<super::ExternalOwnerIdentity> {
    if classify_supertype_kind(kind, super::SupertypeKindEvidence::ProducerClassified)
        != SupertypeClassification::Classified(Some(ClassifiedSupertypeKind::ImplicitSuperclass))
    {
        return None;
    }
    let root = brokk_bifrost_jvm::intrinsics::implicit_superclass_root(language)
        .expect("every implicit superclass edge has a language root in the intrinsic table");
    Some(super::ExternalOwnerIdentity {
        provider_id: std::sync::Arc::from("jvm-intrinsic"),
        owner_fqn: std::sync::Arc::from(root),
    })
}

/// A selected source root keeps ordinary resolution authority. An exhausted
/// negative selected-source read proves the intrinsic root owns this edge.
pub fn selected_implicit_root_presence(
    source: &dyn super::BatchResolutionFragmentSource,
    root: &super::ExternalOwnerIdentity,
    cancellation: &CancellationToken,
) -> Result<super::JvmSelectedRootPresence> {
    source.jvm_selected_root_presence(&root.owner_fqn, cancellation)
}

/// Complete an implicit root only after ordinary reference resolution has had
/// the chance to select a source declaration. The model boundary is derived
/// from the root coordinate, never read from a mutable provider claim.
pub fn combine_implicit_root_reference(
    root: Option<&super::ExternalOwnerIdentity>,
    presence: super::JvmSelectedRootPresence,
    targets: &mut Vec<SemanticId>,
    completion: &mut ResolutionCompletion,
    identities: &SelectedContextIdentities,
    mut intrinsic_identity: impl FnMut(&super::ExternalOwnerIdentity) -> Result<Option<SemanticId>>,
) -> Result<bool> {
    let Some(root) = root else {
        return Ok(true);
    };
    if !targets.is_empty() {
        return Ok(true);
    }
    let replace = match completion {
        ResolutionCompletion::Complete => true,
        ResolutionCompletion::Incomplete(reasons) if reasons.len() == 1 => {
            let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
                b"bifrost-jvm-model-declared-type-boundary:v1",
            );
            hash.field("declared-type-fqn", root.owner_fqn.as_bytes());
            let boundary = identities.named_unaudited_semantic(
                hash.finish(),
                brokk_bifrost_store_api::resolution::FrozenLabel::JvmIntrinsicRoot,
                &format!(
                    "language-defined root `{}` has a fixed complete member inventory",
                    root.owner_fqn
                ),
            );
            reasons.iter().all(|reason| {
                matches!(reason,
                    ResolutionIncompleteReason::UnsupportedSemantic(semantic)
                    | ResolutionIncompleteReason::OpenBoundary { semantic, .. }
                        if *semantic == boundary
                )
            })
        }
        ResolutionCompletion::Incomplete(_) => false,
    };
    if !replace || presence != super::JvmSelectedRootPresence::Ready(false) {
        return Ok(true);
    }
    assert_eq!(
        presence,
        super::JvmSelectedRootPresence::Ready(false),
        "an intrinsic edge requires exhausted selected-source absence"
    );
    let Some(identity) = intrinsic_identity(root)? else {
        return Ok(false);
    };
    targets.push(identity);
    *completion = ResolutionCompletion::Complete;
    Ok(true)
}
