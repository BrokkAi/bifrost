//! JVM inventory and external-publication reads whose signatures use only L1
//! vocabulary.
//!
//! Deferred: `publish_jvm_external_owner_inventory_from_activation`
//! (`ActiveSemanticModelShard`, `ResolvedActiveSemanticModels`),
//! `jvm_external_publication_status_with_certificate`,
//! `publish_jvm_external_projection_with_certificate` (`JvmExternalProjection`,
//! `FnOnce`/`Fn` closures), and `jvm_inventory_publication_clock`
//! (`JvmInventoryPublicationClock`).

use crate::{
    error::Result, jvm_external_inventory::JvmExternalInventoryWrite,
    jvm_external_publication::JvmExternalCertificate, jvm_inventory::JvmInventoryMemberRow,
    snapshot::WorkspaceSnapshots,
};
use brokk_bifrost_semantic_api::analyzer::semantic_model::{MemberFact, TypeFact};

/// Storage-neutral JVM inventory and external-publication reads.
#[doc(hidden)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub trait JvmStoreApi: Send + Sync {
    fn jvm_external_certified_generation(
        &self,
        certificates: Vec<JvmExternalCertificate>,
        receipts: Vec<String>,
    ) -> Result<Option<i64>>;
    fn jvm_external_inventory_generation(&self) -> Result<i64>;
    fn jvm_external_provider_inventory_digest(&self, provider: &str) -> Result<[u8; 32]>;
    fn jvm_external_source_certificates(
        &self,
        providers: &[String],
    ) -> Result<Vec<JvmExternalCertificate>>;
    fn jvm_inventory_digests(&self, providers: &[String]) -> Result<Vec<(String, [u8; 32])>>;
    fn jvm_inventory_provider_exists(&self, provider: &str) -> Result<bool>;
    fn jvm_inventory_writable(&self) -> Result<bool>;
    fn publish_jvm_external_inventory_facts<'a>(
        &self,
        provider_id: String,
        types: &mut dyn Iterator<Item = &'a TypeFact>,
        members: &mut dyn Iterator<Item = &'a MemberFact>,
        complete: bool,
    ) -> Result<JvmExternalInventoryWrite>;
    fn reconcile_jvm_package_contexts(&self, snapshots: &WorkspaceSnapshots) -> Result<()>;
    fn visit_jvm_inventory_snapshot(
        &self,
        providers: &[String],
        visit: &mut dyn FnMut(JvmInventoryMemberRow<'_>) -> Result<()>,
    ) -> Result<Vec<(String, [u8; 32])>>;
}
