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
    Available,
    Unavailable,
    Conflict,
}

use crate::model_catalog::CatalogValue;
#[derive(Debug)]
pub struct JvmExternalProjection {
    pub semantic_sha256: String,
    pub provider_id: String,
    pub source_identity: String,
    pub owners: Vec<Vec<CatalogValue>>,
    pub members: Vec<Vec<CatalogValue>>,
    pub supertypes: Vec<Vec<CatalogValue>>,
}
