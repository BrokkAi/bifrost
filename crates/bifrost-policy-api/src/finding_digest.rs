//! Domain-separated policy finding and vulnerability digests.

use crate::{
    AssertionFindingAnchor, MatchFindingAnchor, PolicyFindingId, PolicyId,
    update_stable_semantic_identity,
};
use brokk_bifrost_analysis::analyzer::canonical_hash::write_length_prefixed as update_length_prefixed;
use sha2::{Digest, Sha256};

const POLICY_FINDING_DOMAIN: &[u8] = b"bifrost-policy-finding/v1";
const POLICY_VULNERABILITY_DOMAIN: &[u8] = b"bifrost-policy-vulnerability/v1";

enum AnchorKind {
    Match,
    Assertion,
}

fn policy_finding_hasher(policy_id: &PolicyId, analysis_type: AnchorKind) -> Sha256 {
    let mut hasher = Sha256::new();
    update_length_prefixed(&mut hasher, POLICY_FINDING_DOMAIN);
    update_analysis_kind(&mut hasher, analysis_type);
    update_length_prefixed(&mut hasher, policy_id.as_str().as_bytes());
    hasher
}

fn vulnerability_hasher(analysis_type: AnchorKind) -> Sha256 {
    let mut hasher = Sha256::new();
    update_length_prefixed(&mut hasher, POLICY_VULNERABILITY_DOMAIN);
    update_analysis_kind(&mut hasher, analysis_type);
    hasher
}

/// Backend anchor-based constructors for stable finding identities.
pub trait PolicyFindingIdExt: Sized {
    fn from_match_anchor(policy_id: &PolicyId, anchor: &MatchFindingAnchor) -> Self;
    fn from_assertion_anchor(policy_id: &PolicyId, anchor: &AssertionFindingAnchor) -> Self;
    fn from_taint_anchor(policy_id: &PolicyId, anchor: &crate::TaintFindingAnchor) -> Self;
    fn from_typestate_anchor(policy_id: &PolicyId, anchor: &crate::TypestateFindingAnchor) -> Self;
}

impl PolicyFindingIdExt for PolicyFindingId {
    fn from_match_anchor(policy_id: &PolicyId, anchor: &MatchFindingAnchor) -> Self {
        let mut hasher = policy_finding_hasher(policy_id, AnchorKind::Match);
        match anchor {
            MatchFindingAnchor::Strong(anchor) => {
                update_length_prefixed(&mut hasher, b"strong");
                update_length_prefixed(&mut hasher, anchor.result_domain().as_str().as_bytes());
                update_length_prefixed(&mut hasher, anchor.path().as_str().as_bytes());
                if let Some(owner) = anchor.semantic_owner() {
                    update_length_prefixed(&mut hasher, b"owner");
                    update_stable_semantic_identity(&mut hasher, owner);
                } else {
                    update_length_prefixed(&mut hasher, b"no-owner");
                }
                if let Some(source_hash) = anchor.selected_source_sha256() {
                    update_length_prefixed(&mut hasher, b"source-slice");
                    update_length_prefixed(&mut hasher, source_hash.as_bytes());
                } else {
                    update_length_prefixed(&mut hasher, b"no-source-slice");
                }
                update_length_prefixed(&mut hasher, &anchor.occurrence_ordinal().to_be_bytes());
            }
            MatchFindingAnchor::Weak(anchor) => {
                update_length_prefixed(&mut hasher, b"weak");
                update_length_prefixed(&mut hasher, anchor.result_domain().as_str().as_bytes());
                update_length_prefixed(&mut hasher, anchor.path().as_str().as_bytes());
                update_length_prefixed(&mut hasher, anchor.typed_key().as_str().as_bytes());
            }
        }
        Self::from_bytes(hasher.finalize().into())
    }

    fn from_assertion_anchor(policy_id: &PolicyId, anchor: &AssertionFindingAnchor) -> Self {
        let mut hasher = policy_finding_hasher(policy_id, AnchorKind::Assertion);
        update_length_prefixed(&mut hasher, b"strong");
        update_length_prefixed(&mut hasher, anchor.path().as_str().as_bytes());
        update_length_prefixed(&mut hasher, anchor.subject_ast_id().as_bytes());
        update_length_prefixed(&mut hasher, anchor.assert_id().as_bytes());
        Self::from_bytes(hasher.finalize().into())
    }

    fn from_taint_anchor(policy_id: &PolicyId, anchor: &crate::TaintFindingAnchor) -> Self {
        Self::from_bytes(crate::taint_policy_finding_digest(policy_id, anchor))
    }

    fn from_typestate_anchor(policy_id: &PolicyId, anchor: &crate::TypestateFindingAnchor) -> Self {
        Self::from_bytes(crate::typestate_policy_finding_digest(policy_id, anchor))
    }
}

#[doc(hidden)]
pub fn assertion_vulnerability_digest(anchor: &AssertionFindingAnchor) -> [u8; 32] {
    let mut hasher = vulnerability_hasher(AnchorKind::Assertion);
    update_length_prefixed(&mut hasher, b"strong");
    update_length_prefixed(&mut hasher, anchor.path().as_str().as_bytes());
    update_length_prefixed(&mut hasher, anchor.subject_ast_id().as_bytes());
    update_length_prefixed(&mut hasher, anchor.assert_id().as_bytes());
    hasher.finalize().into()
}

#[doc(hidden)]
pub fn match_vulnerability_digest(anchor: &MatchFindingAnchor) -> [u8; 32] {
    let mut hasher = vulnerability_hasher(AnchorKind::Match);
    match anchor {
        MatchFindingAnchor::Strong(anchor) => {
            update_length_prefixed(&mut hasher, b"strong");
            update_length_prefixed(&mut hasher, anchor.result_domain().as_str().as_bytes());
            update_length_prefixed(&mut hasher, anchor.path().as_str().as_bytes());
            if let Some(owner) = anchor.semantic_owner() {
                update_length_prefixed(&mut hasher, b"owner");
                update_stable_semantic_identity(&mut hasher, owner);
            } else {
                update_length_prefixed(&mut hasher, b"no-owner");
            }
            if let Some(source_hash) = anchor.selected_source_sha256() {
                update_length_prefixed(&mut hasher, b"source-slice");
                update_length_prefixed(&mut hasher, source_hash.as_bytes());
            } else {
                update_length_prefixed(&mut hasher, b"no-source-slice");
            }
            update_length_prefixed(&mut hasher, &anchor.occurrence_ordinal().to_be_bytes());
        }
        MatchFindingAnchor::Weak(anchor) => {
            update_length_prefixed(&mut hasher, b"weak");
            update_length_prefixed(&mut hasher, anchor.result_domain().as_str().as_bytes());
            update_length_prefixed(&mut hasher, anchor.path().as_str().as_bytes());
            update_length_prefixed(&mut hasher, anchor.typed_key().as_str().as_bytes());
        }
    }
    hasher.finalize().into()
}

fn update_analysis_kind(hasher: &mut Sha256, analysis_type: AnchorKind) {
    let value = match analysis_type {
        AnchorKind::Match => b"match".as_slice(),
        AnchorKind::Assertion => b"assertion".as_slice(),
    };
    update_length_prefixed(hasher, value);
}
