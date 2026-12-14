//! Query-borrowed engine services used by selected resolution.

pub use brokk_bifrost_resolution::operation::services::{
    ConfigurationCertificate, ModelRuntimeBases, RustDerefModelCapability, RustDerefModelSnapshot,
    SelectedAnalyzerServices, SelectedClassificationModels, SelectedExternalBindingRead,
    SelectedExternalBindingRequest, SelectedLanguageCallContextCapability,
    SelectedMacroFrontierReads, SelectedModelAuthority, SelectedSourceFileCertificate,
    SelectedSourceMembershipRecord, SelectedSourceMembershipRecording,
};
use std::sync::Arc;

use crate::analyzer::resolution::ExternalOwnerIdentity;
#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::store::active_models::ResolvedActiveSemanticModels;
#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::{CodeUnit, ProjectFile};

/// Adapts the operation's services to the engine's narrower receiver proof host.
#[derive(Clone, Copy)]
pub(crate) struct ReceiverProofBridge<'a>(pub &'a dyn SelectedAnalyzerServices);

impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal for ReceiverProofBridge<'_> {
    fn refuse_read_reuse(&self) {
        self.0.refuse_read_reuse()
    }
}

impl crate::analyzer::resolution::receiver_proof_services::ReceiverProofServices
    for ReceiverProofBridge<'_>
{
    fn record_selected_receiver_proof(
        &self,
        question: &crate::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        answer: &crate::analyzer::semantic::read_ledger::SelectedReceiverProofAnswer,
    ) {
        self.0.record_selected_receiver_proof(question, answer)
    }

    fn capture_selected_receiver_proof(
        &self,
        read: &mut dyn FnMut() -> super::super::Result<()>,
    ) -> (
        super::super::Result<()>,
        Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,
    ) {
        self.0.capture_selected_receiver_proof(read)
    }

    fn replay_selected_receiver_proof(
        &self,
        receipt: &(dyn std::any::Any + Send + Sync),
    ) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>> {
        self.0.replay_selected_receiver_proof(receipt)
    }
}

/// Selected declaration authority, before any intrinsic fallback. `None` is
/// absence; `Some(None)` is ambiguous authority and must stay open.
pub(in crate::analyzer::store) fn selected_jvm_declaration_owner(
    relations: &super::nominal_rules::ExternalOwnerRelations,
    connection: &rusqlite::Connection,
    authority: Option<&(dyn SelectedModelAuthority + Send + Sync)>,
    providers: &[String],
    fqn: &str,
    generation: i64,
) -> super::super::Result<Option<Option<ExternalOwnerIdentity>>> {
    selected_jvm_declaration_owner_with_memo_proof(
        relations, connection, authority, providers, fqn, generation,
    )
    .map(super::super::jvm_external_publication::JvmInventoryMemoValue::into_value)
}

pub(in crate::analyzer::store) fn selected_jvm_declaration_owner_with_memo_proof(
    relations: &super::nominal_rules::ExternalOwnerRelations,
    connection: &rusqlite::Connection,
    authority: Option<&(dyn SelectedModelAuthority + Send + Sync)>,
    providers: &[String],
    fqn: &str,
    generation: i64,
) -> super::super::Result<
    super::super::jvm_external_publication::JvmInventoryMemoValue<
        Option<Option<ExternalOwnerIdentity>>,
    >,
> {
    use super::super::jvm_external_publication::{JvmInventoryMemoProof, JvmInventoryMemoValue};
    if let Some(authority) = authority {
        if let Some(owner) = authority.declared_jvm_owner(fqn) {
            return Ok(JvmInventoryMemoValue::new(
                Some(Some(owner)),
                JvmInventoryMemoProof::Immutable,
            ));
        }
        if authority.declares_jvm_type(fqn) {
            return Ok(JvmInventoryMemoValue::new(
                Some(None),
                JvmInventoryMemoProof::Immutable,
            ));
        }
    }
    if providers.is_empty() {
        return Ok(JvmInventoryMemoValue::new(
            None,
            JvmInventoryMemoProof::Immutable,
        ));
    }
    let providers = serde_json::to_string(providers).expect("string provider identities serialize");
    // Inventory drift is unavailable, distinct from competing selected owners.
    let guarded = super::super::jvm_external_publication::jvm_inventory_guarded_memo_sql(
        relations.declaration_owner,
        3,
        2,
        4,
    );
    let (provider, present, current, sealed): (Option<String>, Option<i64>, bool, bool) =
        connection.query_row(
            &guarded,
            rusqlite::params![
                fqn,
                providers,
                generation,
                super::super::jvm_external_publication::jvm_external_projection_identity()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    if !current {
        return Err(super::super::StoreError::stale_resolution(
            "JVM provider inventory changed during the request",
        ));
    }
    let provider = present.map(|_| provider);
    Ok(JvmInventoryMemoValue::new(
        provider.map(|provider| {
            provider.map(|provider| ExternalOwnerIdentity {
                provider_id: Arc::from(provider),
                owner_fqn: Arc::from(fqn),
            })
        }),
        JvmInventoryMemoProof::from_sealed(sealed, generation),
    ))
}

/// Direct reader fixtures: services that record nothing, so every selected
/// read refuses reuse and answers as it would without a ledger.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Default)]
pub struct UnrecordedSelectedServices;

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_core::analyzer::memo_attribution::ReadReuseRefusal
    for UnrecordedSelectedServices
{
    fn refuse_read_reuse(&self) {}
}

#[cfg(any(test, feature = "test-support"))]
impl SelectedAnalyzerServices for UnrecordedSelectedServices {
    fn selected_read_recorder(
        &self,
    ) -> Option<super::super::selected_read::SelectedReadRecorder<'_>> {
        None
    }
    fn record_selected_dependency(
        &self,
        _dependency: &super::super::selected_read::SelectedDependency,
    ) -> super::super::Result<()> {
        Ok(())
    }
    fn declarations_named(&self, _file: &ProjectFile, _name: &str) -> Vec<CodeUnit> {
        Vec::new()
    }
    fn verified_declaration(&self, _expected: &CodeUnit) -> Option<CodeUnit> {
        None
    }
    fn external_inventory_providers(
        &self,
        _models: &ResolvedActiveSemanticModels,
    ) -> std::result::Result<
        Vec<String>,
        brokk_bifrost_resolution::operation::services::ExternalInventoryStop,
    > {
        Ok(Vec::new())
    }
    fn active_models(&self) -> Option<Arc<ResolvedActiveSemanticModels>> {
        None
    }
    fn model_authority(&self) -> Option<Arc<dyn SelectedModelAuthority + Send + Sync>> {
        None
    }
}
