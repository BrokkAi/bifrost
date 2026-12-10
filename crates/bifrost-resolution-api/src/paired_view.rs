//! Paired-view reconcile input shared with the incremental Rust fixpoint.

use brokk_bifrost_core::gitblob::ParseVariant;
use brokk_bifrost_store_api::Oid;
use brokk_bifrost_store_api::snapshot::{
    GenerationId, WorkspaceProjectionIncarnations, WorkspaceSnapshots,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacedOid {
    pub storage_language: String,
    pub oid: Oid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPathChange {
    pub base: Option<PlacedOid>,
    pub head: Option<PlacedOid>,
    pub rel_path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobPublicationStamp {
    pub storage_language: String,
    pub parse_variant: ParseVariant,
    pub oid: Oid,
    pub generation: GenerationId,
    pub analysis_epoch: &'static str,
    pub resolution_epoch: &'static str,
    pub facts_published: bool,
}

#[derive(Clone, Debug)]
pub struct PairedViewReconcileInput {
    pub base: WorkspaceSnapshots,
    pub head: WorkspaceSnapshots,
    pub paths: Vec<PairedPathChange>,
    pub manifests: Vec<usize>,
    pub foreign: Vec<usize>,
    pub stamps: Vec<BlobPublicationStamp>,
    pub base_incarnations: WorkspaceProjectionIncarnations,
    pub head_incarnations: WorkspaceProjectionIncarnations,
}
