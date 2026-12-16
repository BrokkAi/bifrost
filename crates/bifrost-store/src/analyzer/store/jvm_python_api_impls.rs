//! Concrete forwarding and transaction-local Python read adapter.
use super::*;
use crate::analyzer::semantic_model::csmi::CsmiArtifactDigest;
use brokk_bifrost_core::analyzer::config::PythonDeclaredEnvironmentConfig;
use brokk_bifrost_resolution::active_models::{
    ActiveSemanticModelShard, ResolvedActiveSemanticModels,
};
use brokk_bifrost_resolution::store_jvm_python_api::*;
use brokk_bifrost_store_api::{
    jvm_external_publication::*, python_runtime::*, python_unit_summaries::*,
};

use std::path::Path;
impl AnalyzerStoreJvmPythonApi for AnalyzerStore {
    fn publish_jvm_external_receipted_projection(
        &self,
        source: JvmExternalProjection,
    ) -> Result<bool> {
        AnalyzerStore::publish_jvm_external_receipted_projection(self, source, || false)
    }
    fn jvm_external_partial_receipt(&self, provider: &str, receipt: &str) -> Result<bool> {
        AnalyzerStore::jvm_external_partial_receipt(self, provider, receipt)
    }

    fn jvm_external_uncertified_receipts(&self, providers: &[String]) -> Result<Vec<String>> {
        AnalyzerStore::jvm_external_uncertified_receipts(self, providers)
    }
    fn jvm_inventory_read_clock(
        &self,
        generation: i64,
    ) -> brokk_bifrost_resolution::model_catalog::JvmInventoryReadClock {
        AnalyzerStore::jvm_inventory_read_clock(self, generation)
    }
    fn jvm_external_publication_status_with_certificate(
        &self,
        source: JvmExternalProjection,
    ) -> Result<(JvmExternalPublication, Option<JvmExternalCertificate>)> {
        AnalyzerStore::jvm_external_publication_status_with_certificate(self, source)
    }
    fn publish_jvm_external_owner_inventory_from_activation(
        &self,
        shard: &ActiveSemanticModelShard,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<()> {
        AnalyzerStore::publish_jvm_external_owner_inventory_from_activation(self, shard, active)
    }
    fn publish_jvm_external_owner_inventories_from_activation(
        &self,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<()> {
        AnalyzerStore::publish_jvm_external_owner_inventories_from_activation(self, active)
    }
    fn publish_jvm_external_owner_inventories_from_activation_with_cancellation(
        &self,
        active: &ResolvedActiveSemanticModels,
        cancellation: &brokk_bifrost_core::CancellationToken,
    ) -> Result<()> {
        AnalyzerStore::publish_jvm_external_owner_inventories_from_activation_with_cancellation(
            self,
            active,
            cancellation,
        )
    }
    fn publish_jvm_external_projection_with_certificate(
        &self,
        source: &mut dyn FnMut() -> Result<Option<JvmExternalProjection>>,
        cancelled: Box<dyn Fn() -> bool + Send + 'static>,
    ) -> Result<(JvmExternalPublication, Option<JvmExternalCertificate>)> {
        AnalyzerStore::publish_jvm_external_projection_with_certificate(self, source, cancelled)
    }
    fn publish_python_runtime_providers(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration_input: Option<PythonRuntimeConfigurationInput>,
        evidence_digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        cancellation: &CancellationToken,
    ) -> Result<PythonRuntimeProviderPublication> {
        AnalyzerStore::publish_python_runtime_providers(
            self,
            base_snapshot,
            incarnation,
            configuration_input.map(|input| {
                if input.relative_path.is_empty() || !Path::new(&input.relative_path).components().all(|component| matches!(component, std::path::Component::Normal(_))) {
                    return Err(StoreError::corrupt("python runtime configuration path must be nonempty and workspace relative"));
                }
                if !input.file_present && !input.source_bytes.is_empty() {
                    return Err(StoreError::corrupt("absent python runtime configuration must have empty source bytes"));
                }
                let mut captured =
                    WorkspaceConfigurationInput::new(input.relative_path, input.source_bytes);
                captured.file_present = input.file_present;
                Ok(captured)
            }).transpose()?,
            evidence_digest,
            environments,
            cancellation,
        )
    }
    fn publish_python_runtime_providers_with_active_set(
        &self,
        base: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration: Option<WorkspaceConfigurationInput>,
        digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        desired: Option<SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<PublishedSemanticPackActiveSet>,
    )> {
        AnalyzerStore::publish_python_runtime_providers_with_active_set(
            self,
            base,
            incarnation,
            configuration,
            digest,
            environments,
            desired,
            not_after,
            cancellation,
        )
    }
    fn withdraw_python_runtime_providers_with_active_set(
        &self,
        base: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        desired: Option<SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<PublishedSemanticPackActiveSet>,
    )> {
        AnalyzerStore::withdraw_python_runtime_providers_with_active_set(
            self,
            base,
            incarnation,
            desired,
            not_after,
            cancellation,
        )
    }
    fn matches_python_runtime_recovery(
        &self,
        publication: &PythonRuntimeProviderPublication,
    ) -> Result<bool> {
        AnalyzerStore::matches_python_runtime_recovery(self, publication)
    }
    fn python_selected_summary(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
    ) -> Result<Option<i64>> {
        AnalyzerStore::python_selected_summary(self, snapshot, profile)
    }
    fn python_environment_ready(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
        producer_epoch: &str,
        workspace_root: PythonWorkspaceRootReader,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        AnalyzerStore::python_environment_ready(
            self,
            snapshot,
            profile,
            producer_epoch,
            workspace_root,
            cancellation,
        )
    }
    fn python_environment_ready_witness(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
        producer_epoch: &str,
        workspace_root: PythonWorkspaceRootReader,
        cancellation: &CancellationToken,
    ) -> Result<Option<PythonEnvironmentReadyWitness>> {
        AnalyzerStore::python_environment_ready_witness(
            self,
            snapshot,
            profile,
            producer_epoch,
            workspace_root,
            cancellation,
        )
    }
    fn python_environment_witness_current(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
        producer_epoch: &str,
        witness: PythonEnvironmentReadyWitness,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        AnalyzerStore::python_environment_witness_current(
            self,
            snapshot,
            profile,
            producer_epoch,
            witness,
            cancellation,
        )
    }
    fn reconcile_python_environment(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: PythonSummaryProfile,
        workspace_root: PythonWorkspaceRootReader,
        cancellation: &CancellationToken,
    ) -> Result<PythonSummaryReceipt> {
        AnalyzerStore::reconcile_python_environment(
            self,
            snapshot,
            profile,
            workspace_root,
            cancellation,
        )
    }
    fn with_python_runtime_acquisition_read(
        &self,
        acquisition_id: PythonRuntimeAcquisitionId,
        selected_snapshot: &WorkspaceSnapshotId,
        read: &mut dyn FnMut(&dyn PythonRuntimeAcquisitionReadApi) -> Result<()>,
    ) -> Result<()> {
        self.with_python_runtime_acquisition(acquisition_id, selected_snapshot, |tx| {
            read(&AcquisitionRead {
                conn: tx,
                acquisition_id,
                selected_snapshot,
            })
        })
    }
}
struct AcquisitionRead<'a> {
    conn: &'a Connection,
    acquisition_id: PythonRuntimeAcquisitionId,
    selected_snapshot: &'a WorkspaceSnapshotId,
}
impl PythonRuntimeAcquisitionReadApi for AcquisitionRead<'_> {
    fn python_runtime_declared_environment(
        &self,
        environment_id: i64,
    ) -> Result<Option<(PythonDeclaredEnvironmentConfig, CsmiArtifactDigest)>> {
        python_runtime::python_runtime_declared_environment(
            self.conn,
            self.acquisition_id.get(),
            environment_id,
        )
    }
    fn python_runtime_environment_source_scope(&self, environment: i64) -> Result<String> {
        python_runtime::python_runtime_environment_source_scope(
            self.conn,
            self.acquisition_id,
            environment,
        )
    }
    fn python_runtime_artifacts_for_environment(
        &self,
        environment: i64,
    ) -> Result<Vec<PythonRuntimeArtifactInventory>> {
        python_runtime::python_runtime_artifacts_for_environment(
            self.conn,
            self.acquisition_id,
            environment,
        )
    }
    fn python_runtime_provider_lookup(
        &self,
        source: &Path,
        import: &str,
    ) -> Result<PythonRuntimeLookupRows> {
        python_runtime::python_runtime_provider_lookup(
            self.conn,
            self.acquisition_id,
            self.selected_snapshot,
            source,
            import,
        )
    }
    fn python_runtime_artifact_member_inventory(
        &self,
        artifact: i64,
    ) -> Result<Vec<PythonRuntimeArtifactMemberRow>> {
        python_runtime::python_runtime_artifact_member_inventory(
            self.conn,
            self.acquisition_id,
            artifact,
        )
    }
    fn python_runtime_scope_frontiers(
        &self,
        environment: i64,
        import: &str,
    ) -> Result<Vec<PythonRuntimeFrontierRow>> {
        python_runtime::python_runtime_scope_frontiers(
            self.conn,
            self.acquisition_id,
            environment,
            import,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_resolution::store_jvm_python_api::read_python_runtime_acquisition;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#15556: Python acquisition callbacks could substitute an unvalidated acquisition or snapshot"
    )]
    fn acquisition_reads_remain_bound_to_validated_selection() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let publish = |marker: &str| {
            let snapshot = python_runtime::test_support::empty_python_snapshot(
                &store,
                &WorkspaceId(marker.repeat(64)),
                "bound-python-acquisition",
            );
            store
                .publish_python_runtime_providers(
                    &snapshot,
                    store
                        .capture_workspace_projection_incarnation(&snapshot)
                        .unwrap(),
                    None,
                    [marker.as_bytes()[0]; 32],
                    vec![PythonRuntimeEnvironmentInput {
                        source_scope: "src".into(),
                        status: PythonRuntimeStatus::Unresolved,
                        diagnostic: Some(marker.to_owned()),
                        artifacts: vec![],
                        frontiers: vec![],
                        declared_environment: None,
                        project_config: None,
                    }],
                    &CancellationToken::default(),
                )
                .unwrap()
        };
        let first = publish("a");
        let second = publish("b");
        assert_ne!(first.acquisition_id, second.acquisition_id);
        let mut environments = Vec::new();
        for (publication, marker) in [(&first, "a"), (&second, "b")] {
            let environment = read_python_runtime_acquisition(
                &store,
                publication.acquisition_id,
                &publication.snapshot,
                |read| {
                    let rows =
                        read.python_runtime_provider_lookup(Path::new("src/module.py"), "module")?;
                    assert_eq!(rows.scopes.len(), 1);
                    assert_eq!(rows.scopes[0].diagnostic.as_deref(), Some(marker));
                    let environment = rows.scopes[0].environment_id;
                    assert_eq!(
                        read.python_runtime_environment_source_scope(environment)?,
                        "src"
                    );
                    assert!(
                        read.python_runtime_declared_environment(environment)?
                            .is_none()
                    );
                    assert!(
                        read.python_runtime_artifacts_for_environment(environment)?
                            .is_empty()
                    );
                    assert!(
                        read.python_runtime_artifact_member_inventory(-1)?
                            .is_empty()
                    );
                    let _frontiers = read.python_runtime_scope_frontiers(environment, "module")?;
                    Ok(environment)
                },
            )
            .unwrap();
            environments.push(environment);
        }
        assert_ne!(environments[0], environments[1]);
        read_python_runtime_acquisition(&store, first.acquisition_id, &first.snapshot, |read| {
            assert!(
                read.python_runtime_environment_source_scope(environments[1])
                    .is_err()
            );
            Ok(())
        })
        .unwrap();
        let mismatch: Result<()> =
            read_python_runtime_acquisition(&store, first.acquisition_id, &second.snapshot, |_| {
                panic!("mismatched snapshot must be rejected before lending the adapter")
            });
        assert!(mismatch.is_err_and(|error| error.is_stale_resolution()));
    }
}
