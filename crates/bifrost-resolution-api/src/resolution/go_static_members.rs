//! Query-local Go static member evidence shared by selector projection and
//! interface satisfaction.

use super::{ResolutionCompletion, SemanticId};

/// A language decision, not an inventory or analysis gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoMemberRejectionCause {
    ReceiverNotAddressable,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct GoStaticMemberRejection {
    pub target: SemanticId,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    pub owners: Box<[SemanticId]>,
    pub cause: GoMemberRejectionCause,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct GoStaticMemberCandidate {
    pub definition: SemanticId,
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    pub promotion_depth: usize,
    pub signature: Option<super::LoweredCallableSignatureProperty>,
    pub signature_types: Vec<super::TypedFrontierState>,
    pub signature_types_complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoStaticMembership {
    Present,
    Excluded,
    Open,
}

/// Query-local source member evidence. Completion retains ordinary selector
/// diagnostics; search_completion separates inventory from receiver eligibility.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct GoStaticTypeMember {
    pub candidates: Vec<GoStaticMemberCandidate>,
    pub rejected: Vec<GoStaticMemberRejection>,
    pub completion: ResolutionCompletion,
    pub search_completion: ResolutionCompletion,
    pub intrinsic_types: Vec<super::FactIntrinsicTypeDescriptor>,
    pub receiver_is_interface: bool,
}

/// A member decides method-set membership only after all shallower paths close.
/// Both selector projection and interface satisfaction use this same decision.
pub fn go_member_membership(
    members: impl IntoIterator<
        Item = brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind,
    >,
    rejected: impl IntoIterator<Item = GoMemberRejectionCause>,
    search_completion: &ResolutionCompletion,
) -> GoStaticMembership {
    use brokk_bifrost_core::analyzer::resolution_facts::ResolutionMemberKind;
    if search_completion != &ResolutionCompletion::Complete {
        return GoStaticMembership::Open;
    }
    let mut members = members.into_iter();
    match (members.next(), members.next()) {
        (Some(ResolutionMemberKind::Method), None) => GoStaticMembership::Present,
        (Some(ResolutionMemberKind::Field), None) => GoStaticMembership::Excluded,
        (None, None)
            if rejected.into_iter().all(|cause| match cause {
                GoMemberRejectionCause::ReceiverNotAddressable => true,
            }) =>
        {
            GoStaticMembership::Excluded
        }
        _ => GoStaticMembership::Open,
    }
}

impl GoStaticTypeMember {
    pub fn membership(&self) -> GoStaticMembership {
        go_member_membership(
            self.candidates.iter().map(|member| member.kind),
            self.rejected.iter().map(|rejection| rejection.cause),
            &self.search_completion,
        )
    }
}
