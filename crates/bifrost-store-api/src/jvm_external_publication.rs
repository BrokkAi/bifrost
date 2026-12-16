/// Certificate observed by the request's own publication transaction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct JvmExternalCertificate {
    pub provider_id: String,
    pub projection_identity: [u8; 32],
    pub source_identity: String,
    pub projection_digest: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JvmExternalPublication {
    /// An exact projection sealed for absence proofs.
    Available,
    /// Positive rows published without certifying absence.
    Uncertified,
    Unavailable,
    Conflict,
}

use crate::model_catalog::CatalogValue;
#[derive(Debug)]
pub struct JvmExternalProjection {
    pub semantic_sha256: String,
    pub provider_id: String,
    pub source_identity: String,
    /// Complete input, with no visible positive inventory record dropped.
    pub exhaustive: bool,
    pub owners: Vec<Vec<CatalogValue>>,
    pub members: Vec<Vec<CatalogValue>>,
    pub supertypes: Vec<Vec<CatalogValue>>,
}

impl JvmExternalProjection {
    pub fn extend_projection(
        &mut self,
        shard: Self,
        owner_names: &mut std::collections::HashSet<String>,
    ) {
        fn owner_name(row: &[CatalogValue]) -> &str {
            match &row[1] {
                CatalogValue::Text(name) => name.as_str(),
                _ => unreachable!("projected owner name is text"),
            }
        }
        let duplicate_owners = shard
            .owners
            .iter()
            .filter(|owner| owner_names.contains(owner_name(owner)))
            .map(|owner| owner_name(owner).to_owned())
            .collect::<std::collections::HashSet<_>>();
        owner_names.extend(
            shard
                .owners
                .iter()
                .map(|owner| owner_name(owner).to_owned()),
        );
        self.exhaustive &= shard.exhaustive && duplicate_owners.is_empty();
        self.owners.extend(
            shard
                .owners
                .into_iter()
                .filter(|owner| !duplicate_owners.contains(owner_name(owner))),
        );
        self.members.extend(
            shard
                .members
                .into_iter()
                .filter(|member| !duplicate_owners.contains(owner_name(member))),
        );
        self.supertypes.extend(
            shard
                .supertypes
                .into_iter()
                .filter(|parent| !duplicate_owners.contains(owner_name(parent))),
        );
    }
}
