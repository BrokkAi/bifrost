//! Immutable hierarchy walk output; execution stays in the solver.

use super::model::{EndpointSignature, ResolutionCompletion, SemanticId};

/// One declared or implicit base of an owner, with every target the walk bound.
#[derive(Debug)]
#[doc(hidden)]
pub struct HierarchyEdgeProjection {
    pub implicit: bool,
    pub kind: Option<crate::resolution::NominalSupertypeKind>,
    pub implicit_undecided: bool,
    pub implicit_external: bool,
    pub ordinal: u32,
    pub reference: SemanticId,
    pub targets: Vec<SemanticId>,
    /// What keeps the base's binding from being exact. A bound target makes the
    /// shared member walk ignore it; an unbound edge is open because of it.
    pub binding: ResolutionCompletion,
    /// Evidence about the reference that holds whether or not it bound.
    pub residual: ResolutionCompletion,
    /// Type-argument transfer evidence.
    pub transfer: ResolutionCompletion,
}

/// An owner reached by the walk. `expanded` is false when the walk stopped
/// before reading this owner's edges.
#[derive(Debug)]
#[doc(hidden)]
pub struct HierarchyNodeProjection {
    pub owner: SemanticId,
    pub expanded: bool,
    pub inventory_complete: bool,
    pub cyclic: bool,
    pub completion: ResolutionCompletion,
    pub edges: Vec<HierarchyEdgeProjection>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct HierarchyProjection {
    pub stop: Option<HierarchyStop>,
    pub root: SemanticId,
    /// The selected linearization, root first. Empty unless the order is complete
    /// and one was requested; a direct-bases request has no order and its
    /// `nodes` holds only the root.
    pub order: Vec<SemanticId>,
    pub order_complete: bool,
    pub order_completion: ResolutionCompletion,
    /// Every owner the walk reached, depth first in edge order from the root.
    pub nodes: Vec<HierarchyNodeProjection>,
    /// The walk's aggregate evidence, including budget and cancellation stops.
    pub completion: ResolutionCompletion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RootUnavailableReason {
    MissingSourceProvenance,
    IncompletePreparation,
}

#[derive(Debug)]
#[doc(hidden)]
pub enum HierarchyStop {
    Unavailable {
        endpoint: EndpointSignature,
        reason: RootUnavailableReason,
        completion: ResolutionCompletion,
    },
    Cancelled(ResolutionCompletion),
    Cyclic(ResolutionCompletion),
    Provider(ResolutionCompletion),
    /// A deterministic proof stop with a registered label. Only tests construct
    /// it; it is not cfg-gated so that every crate's match stays exhaustive no
    /// matter which crates enable `test-support` (#12807).
    Deterministic(&'static str),
}

#[cfg(any(test, feature = "test-support"))]
impl HierarchyStop {
    pub fn missing_provenance_for_test(root: SemanticId) -> Self {
        use super::model::{BindingNodeId, ResolutionIncompleteReason, StackPattern};
        Self::Unavailable {
            endpoint: EndpointSignature::new(
                BindingNodeId::universal_root(),
                StackPattern::closed([root]),
                StackPattern::closed(Vec::<BindingNodeId>::new()),
            ),
            reason: RootUnavailableReason::MissingSourceProvenance,
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(root),
            ]),
        }
    }
}
