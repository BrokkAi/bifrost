//! Request-local vocabulary shared by the engine's demand scheduler and the
//! store's shared root closure and member access reduction.

use super::{
    BindingFragmentId, BindingNodeId, DemandRelationKey, DemandRootUnavailableReason,
    PrecedenceStep, ResolutionAnswer, ResolutionCompletion, ResolutionLookupSemanticRecipe,
    SelectedJvmBridgeEvidence, SemanticId,
};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub struct HalfId(pub usize);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum RouteLocation {
    /// The selected unit and its stored container key. This key comes from
    /// relational rows, never from parsing a rendered source path.
    Container { unit: i64, container: String },
    Owner {
        definition: SemanticId,
        scope: Option<BindingNodeId>,
    },
}

/// A declaration already proven by the language's selected-member reader.
/// It has no canonical root-export path identity.
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct SelectedMemberTarget {
    pub fragment: BindingFragmentId,
    pub token: SemanticId,
    pub definition: BindingNodeId,
    pub lookup: ResolutionLookupSemanticRecipe,
    pub completion: ResolutionCompletion,
}

#[doc(hidden)]
pub struct SelectedMemberRouteTarget {
    pub target: SelectedMemberTarget,
    pub location: RouteLocation,
    pub namespace: ResolutionNamespace,
    pub material: BridgeMaterial,
}

#[derive(Clone)]
#[doc(hidden)]
pub struct BridgeMaterial {
    pub source_language: Language,
    pub target_language: Language,
    pub precedence: Option<PrecedenceStep>,
    pub candidate_origin_rank: Option<u32>,
    pub target_definition: Option<BindingNodeId>,
    pub cross_language_evidence: Option<SelectedJvmBridgeEvidence>,
    /// Authored binder whose traversal grants the external callable channel.
    pub callable_import: Option<SemanticId>,
}
impl BridgeMaterial {
    pub fn same_language(language: Language) -> Self {
        Self {
            source_language: language,
            target_language: language,
            precedence: None,
            candidate_origin_rank: None,
            target_definition: None,
            cross_language_evidence: None,
            callable_import: None,
        }
    }
}

#[doc(hidden)]
pub enum Read<T> {
    Ready {
        value: T,
        completion: ResolutionCompletion,
    },
    Unavailable {
        reason: DemandRootUnavailableReason,
        completion: ResolutionCompletion,
    },
    Cancelled(ResolutionCompletion),
}
impl<T> Read<T> {
    #[doc(hidden)]
    pub fn ready(value: T) -> Self {
        Self::Ready {
            value,
            completion: ResolutionCompletion::Complete,
        }
    }
}

// One positioned qualifier obligation; tiers compete only within this key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[doc(hidden)]
pub enum RouteAlternativeOwner {
    Half(HalfId),
    ProviderFrame(DemandRelationKey),
}

/// Whether a selected typed answer keeps a complete terminal referent: it has
/// targets, and every reason it is incomplete for is one of the positioned
/// opens already recorded for the route (#7869; #8500 replaces this arm when all
/// owners become binding targets).
pub fn selected_answer_keeps_complete_terminal(
    answer: &ResolutionAnswer,
    own: &[crate::resolution::ResolutionIncompleteReason],
) -> bool {
    !answer.targets().is_empty()
        && match answer.completion() {
            ResolutionCompletion::Complete => true,
            ResolutionCompletion::Incomplete(reasons) => reasons.iter().all(|r| own.contains(r)),
        }
}
