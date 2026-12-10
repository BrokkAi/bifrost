//! Active model set values and canonical identity.
use brokk_bifrost_core::analyzer::canonical_hash::write_length_prefixed as hash_length_prefixed;
use brokk_bifrost_store_api::{
    declaration_candidates::SemanticPackActivationSourceKind,
    error::{Result, StoreError},
};
use sha2::{Digest, Sha256};
/// Identifies a publication in one store incarnation. Lineage is never rewritten;
/// generation strictly increases with every membership write in that lineage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SemanticPackActiveGeneration {
    pub lineage: [u8; 16],
    pub generation: u64,
}

/// Published membership and its generation. Absence means the store never published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedSemanticPackActiveSet {
    pub generation: SemanticPackActiveGeneration,
    pub active_set: SemanticPackActiveSet,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemanticPackActiveReference {
    pub manifest_digest: String,
    pub source_kind: SemanticPackActivationSourceKind,
    pub source_id: String,
    pub workspace_produced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticPackActiveSet {
    pub active_set_digest: String,
    pub members: Vec<SemanticPackActiveReference>,
}

impl SemanticPackActiveSet {
    pub fn from_members(members: &[SemanticPackActiveReference]) -> Result<Self> {
        let mut members = members.to_vec();
        members.sort();
        validate_semantic_pack_active_references(&members)?;
        let active_set_digest = semantic_pack_active_set_digest(&members)?;
        Ok(Self {
            active_set_digest,
            members,
        })
    }
}

fn validate_semantic_pack_active_references(members: &[SemanticPackActiveReference]) -> Result<()> {
    for member in members {
        if member.manifest_digest.len() != 64
            || !member
                .manifest_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(StoreError::new(format!(
                "semantic-pack manifest digest must be lowercase SHA-256 hex: {:?}",
                member.manifest_digest
            )));
        }
        if member.source_id.is_empty() {
            return Err(StoreError::new(
                "semantic-pack activation source id must not be empty",
            ));
        }
        let expected_workspace_produced = matches!(
            member.source_kind,
            SemanticPackActivationSourceKind::WorkspaceProduced
                | SemanticPackActivationSourceKind::EphemeralWorkspace
        );
        if member.workspace_produced != expected_workspace_produced {
            return Err(StoreError::new(format!(
                "semantic-pack workspace-produced flag disagrees with source kind {:?}",
                member.source_kind
            )));
        }
    }
    let mut seen = brokk_bifrost_core::hash::HashSet::default();
    if members
        .iter()
        .any(|member| !seen.insert(&member.manifest_digest))
    {
        return Err(StoreError::new(
            "semantic-pack active set contains a duplicate manifest digest",
        ));
    }
    Ok(())
}

pub fn semantic_pack_active_set_digest(members: &[SemanticPackActiveReference]) -> Result<String> {
    let mut canonical = members.to_vec();
    canonical.sort();
    validate_semantic_pack_active_references(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost.semantic-pack-active-set.v1\0");
    hasher.update((canonical.len() as u64).to_be_bytes());
    for member in &canonical {
        hash_length_prefixed(&mut hasher, member.manifest_digest.as_bytes());
        hash_length_prefixed(&mut hasher, member.source_kind.as_str().as_bytes());
        hash_length_prefixed(&mut hasher, member.source_id.as_bytes());
        hasher.update([u8::from(member.workspace_produced)]);
    }
    Ok(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15556: separated duplicate digests bypassed adjacent-only validation")]
    fn unsorted_active_references_reject_separated_duplicate_digests() {
        let member = |digest: char| SemanticPackActiveReference {
            manifest_digest: digest.to_string().repeat(64),
            source_kind: SemanticPackActivationSourceKind::Installed,
            source_id: "installed".into(),
            workspace_produced: false,
        };
        assert!(
            validate_semantic_pack_active_references(&[member('a'), member('b'), member('a')])
                .is_err()
        );
        assert!(validate_semantic_pack_active_references(&[member('b'), member('a')]).is_ok());
    }
}
