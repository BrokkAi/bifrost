//! SQL-free JVM publication and pinned Python acquisition capabilities.
use crate::active_models::{ActiveSemanticModelShard, ResolvedActiveSemanticModels};
use brokk_bifrost_core::analyzer::config::PythonDeclaredEnvironmentConfig;
use brokk_bifrost_core::{
    CancellationToken,
    hash::{HashMap, HashSet},
};
use brokk_bifrost_semantic_model::analyzer::semantic_model::csmi::CsmiArtifactDigest;
pub use brokk_bifrost_store_api::python_unit_summaries::PythonEnvironmentReadyWitness;
use brokk_bifrost_store_api::{
    error::{Result, StoreError},
    jvm_external_publication::*,
    python_runtime::*,
    python_unit_summaries::*,
    snapshot::{WorkspaceProjectionIncarnation, WorkspaceSnapshotId},
};
use std::path::{Path, PathBuf};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PythonSummaryProfile {
    pub authority: PythonSummaryAuthority,
    pub observation: PythonSummaryObservation,
    pub roots: Vec<PathBuf>,
    pub ordered: bool,
    /// Exact target/model-selection identity. Unknown target uses zero, and
    /// cannot certify external absence or select a stub as runtime source.
    pub target_digest: [u8; 32],
    /// Declared minimum Python version, not an exact interpreter version. None means the project
    /// has not declared a minimum; availability then uses the undeclared-version floor.
    pub python_version: Option<brokk_bifrost_python::intrinsics::PythonVersion>,
}
#[derive(Default)]
pub struct PythonEnvironmentSnapshotInputs {
    pub files: HashSet<PathBuf>,
    pub configuration: HashMap<PathBuf, String>,
    pub unavailable_configuration: HashSet<PathBuf>,
}
impl PythonEnvironmentSnapshotInputs {
    pub fn contains(&self, relative_path: &Path) -> bool {
        self.files.contains(relative_path)
    }
    pub fn configuration_source(&self, relative_path: &Path) -> Option<&str> {
        self.configuration.get(relative_path).map(String::as_str)
    }
}
pub trait PythonRuntimeAcquisitionReadApi {
    fn python_runtime_declared_environment(
        &self,
        environment_id: i64,
    ) -> Result<Option<(PythonDeclaredEnvironmentConfig, CsmiArtifactDigest)>>;
    fn python_runtime_environment_source_scope(&self, environment: i64) -> Result<String>;
    fn python_runtime_artifacts_for_environment(
        &self,
        environment: i64,
    ) -> Result<Vec<PythonRuntimeArtifactInventory>>;
    fn python_runtime_provider_lookup(
        &self,
        source: &Path,
        import: &str,
    ) -> Result<PythonRuntimeLookupRows>;
    fn python_runtime_artifact_member_inventory(
        &self,
        artifact: i64,
    ) -> Result<Vec<PythonRuntimeArtifactMemberRow>>;
    fn python_runtime_scope_frontiers(
        &self,
        environment: i64,
        import: &str,
    ) -> Result<Vec<PythonRuntimeFrontierRow>>;
}
pub type PythonWorkspaceRootReader = Box<
    dyn Fn(&Path, &PythonEnvironmentSnapshotInputs) -> Result<PythonWorkspaceRoot> + Send + 'static,
>;
pub trait AnalyzerStoreJvmPythonApi: Send + Sync {
    fn publish_jvm_external_receipted_projection(
        &self,
        source: JvmExternalProjection,
    ) -> Result<bool>;
    fn jvm_external_partial_receipt(&self, provider: &str, receipt: &str) -> Result<bool>;

    fn jvm_external_uncertified_receipts(&self, providers: &[String]) -> Result<Vec<String>>;
    fn jvm_inventory_read_clock(
        &self,
        generation: i64,
    ) -> crate::model_catalog::JvmInventoryReadClock;

    fn jvm_external_publication_status_with_certificate(
        &self,
        source: JvmExternalProjection,
    ) -> Result<(JvmExternalPublication, Option<JvmExternalCertificate>)>;
    fn publish_jvm_external_owner_inventory_from_activation(
        &self,
        shard: &ActiveSemanticModelShard,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<()>;
    fn publish_jvm_external_owner_inventories_from_activation(
        &self,
        active: &ResolvedActiveSemanticModels,
    ) -> Result<()> {
        for shard in &active.shards {
            self.publish_jvm_external_owner_inventory_from_activation(shard, active)?;
        }
        Ok(())
    }
    fn publish_jvm_external_owner_inventories_from_activation_with_cancellation(
        &self,
        active: &ResolvedActiveSemanticModels,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("JVM publication cancelled"));
        }
        for shard in &active.shards {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("JVM publication cancelled"));
            }
            self.publish_jvm_external_owner_inventory_from_activation(shard, active)?;
        }
        Ok(())
    }
    /// The callback projects a pinned catalog handle or owned exact artifact bytes.
    fn publish_jvm_external_projection_with_certificate(
        &self,
        source: &mut dyn FnMut() -> Result<Option<JvmExternalProjection>>,
        cancelled: Box<dyn Fn() -> bool + Send + 'static>,
    ) -> Result<(JvmExternalPublication, Option<JvmExternalCertificate>)>;
    fn publish_python_runtime_providers(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration_input: Option<PythonRuntimeConfigurationInput>,
        evidence_digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        cancellation: &CancellationToken,
    ) -> Result<PythonRuntimeProviderPublication>;
    #[allow(clippy::too_many_arguments)]
    fn publish_python_runtime_providers_with_active_set(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        configuration_input: Option<crate::workspace_inputs::WorkspaceConfigurationInput>,
        evidence_digest: [u8; 32],
        environments: Vec<PythonRuntimeEnvironmentInput>,
        desired: Option<crate::store_active_models::SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<crate::store_active_models::PublishedSemanticPackActiveSet>,
    )>;
    fn withdraw_python_runtime_providers_with_active_set(
        &self,
        base_snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        desired: Option<crate::store_active_models::SemanticPackActiveSet>,
        not_after: Option<i64>,
        cancellation: &CancellationToken,
    ) -> Result<(
        PythonRuntimeProviderPublication,
        Option<crate::store_active_models::PublishedSemanticPackActiveSet>,
    )>;
    fn matches_python_runtime_recovery(
        &self,
        publication: &PythonRuntimeProviderPublication,
    ) -> Result<bool>;
    fn python_selected_summary(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
    ) -> Result<Option<i64>>;
    fn python_environment_ready(
        &self,
        _snapshot: &WorkspaceSnapshotId,
        _profile: &PythonSummaryProfile,
        _producer_epoch: &str,
        _workspace_root: PythonWorkspaceRootReader,
        _cancellation: &CancellationToken,
    ) -> Result<bool> {
        Ok(false)
    }
    fn python_environment_ready_witness(
        &self,
        _snapshot: &WorkspaceSnapshotId,
        _profile: &PythonSummaryProfile,
        _producer_epoch: &str,
        _workspace_root: PythonWorkspaceRootReader,
        _cancellation: &CancellationToken,
    ) -> Result<Option<PythonEnvironmentReadyWitness>> {
        Ok(None)
    }
    fn python_environment_witness_current(
        &self,
        _snapshot: &WorkspaceSnapshotId,
        _profile: &PythonSummaryProfile,
        _producer_epoch: &str,
        _witness: PythonEnvironmentReadyWitness,
        _cancellation: &CancellationToken,
    ) -> Result<bool> {
        Ok(false)
    }
    fn reconcile_python_environment(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: PythonSummaryProfile,
        workspace_root: PythonWorkspaceRootReader,
        cancellation: &CancellationToken,
    ) -> Result<PythonSummaryReceipt>;
    fn with_python_runtime_acquisition_read(
        &self,
        acquisition_id: PythonRuntimeAcquisitionId,
        selected_snapshot: &WorkspaceSnapshotId,
        read: &mut dyn FnMut(&dyn PythonRuntimeAcquisitionReadApi) -> Result<()>,
    ) -> Result<()>;
}
/// Preserve a typed callback result while the store owns the entire read pin.
pub fn read_python_runtime_acquisition<T>(
    store: &dyn AnalyzerStoreJvmPythonApi,
    id: PythonRuntimeAcquisitionId,
    snapshot: &WorkspaceSnapshotId,
    read: impl FnOnce(&dyn PythonRuntimeAcquisitionReadApi) -> Result<T>,
) -> Result<T> {
    let mut read = Some(read);
    let mut result = None;
    store.with_python_runtime_acquisition_read(id, snapshot, &mut |api| {
        let read = read.take().ok_or_else(|| {
            StoreError::corrupt("python runtime acquisition callback invoked more than once")
        })?;
        result = Some(read(api)?);
        Ok(())
    })?;
    result.ok_or_else(|| StoreError::corrupt("python runtime acquisition callback did not execute"))
}
const _: fn(&dyn crate::store_api::AnalyzerStoreApi) = |store| {
    let _ = store.jvm_external_publication_status_with_certificate(JvmExternalProjection {
        semantic_sha256: String::new(),
        provider_id: String::new(),
        source_identity: String::new(),
        exhaustive: true,
        owners: vec![],
        members: vec![],
        supertypes: vec![],
    });
    let _ = |shard: &ActiveSemanticModelShard, active: &ResolvedActiveSemanticModels| {
        store.publish_jvm_external_owner_inventory_from_activation(shard, active)
    };
    let _ = store
        .publish_jvm_external_projection_with_certificate(&mut || Ok(None), Box::new(|| false));
    let _ = |snapshot: &WorkspaceSnapshotId, incarnation, profile: PythonSummaryProfile, id| {
        let cancellation = CancellationToken::new();
        let _ = store.publish_python_runtime_providers(
            snapshot,
            incarnation,
            None,
            [0; 32],
            vec![],
            &cancellation,
        );
        let _ = store.python_selected_summary(snapshot, &profile);
        let _ = store.reconcile_python_environment(
            snapshot,
            profile,
            Box::new(|_, _| unreachable!()),
            &cancellation,
        );
        let _ = store.with_python_runtime_acquisition_read(id, snapshot, &mut |_| Ok(()));
    };
};

/// Exact optional Python workspace configuration capture.
pub struct PythonRuntimeConfigurationInput {
    pub relative_path: String,
    pub source_bytes: Box<[u8]>,
    pub file_present: bool,
}

pub use brokk_bifrost_store_api::jvm_external_publication::JvmExternalProjection;
pub use brokk_bifrost_store_api::python_runtime::{
    PythonRuntimeArtifactInventory, PythonRuntimeArtifactMemberRow, PythonRuntimeFrontierRow,
    PythonRuntimeLookupRows, PythonRuntimeProviderCandidateRow, PythonRuntimeScopeRow,
};

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_store_api::{
        error::StoreErrorKind,
        snapshot::{GenerationId, WorkspaceId},
    };
    use brokk_bifrost_test_macros::hardwon;

    struct CallbackStore {
        calls: usize,
    }
    impl AnalyzerStoreJvmPythonApi for CallbackStore {
        fn publish_jvm_external_receipted_projection(
            &self,
            _: JvmExternalProjection,
        ) -> Result<bool> {
            unimplemented!()
        }
        fn jvm_external_partial_receipt(&self, _: &str, _: &str) -> Result<bool> {
            unimplemented!()
        }

        fn jvm_external_uncertified_receipts(&self, _providers: &[String]) -> Result<Vec<String>> {
            unimplemented!()
        }
        fn jvm_inventory_read_clock(
            &self,
            _generation: i64,
        ) -> crate::model_catalog::JvmInventoryReadClock {
            unimplemented!()
        }
        fn jvm_external_publication_status_with_certificate(
            &self,
            _source: JvmExternalProjection,
        ) -> Result<(JvmExternalPublication, Option<JvmExternalCertificate>)> {
            unimplemented!()
        }
        fn publish_jvm_external_owner_inventory_from_activation(
            &self,
            _shard: &ActiveSemanticModelShard,
            _active: &ResolvedActiveSemanticModels,
        ) -> Result<()> {
            unimplemented!()
        }
        fn publish_jvm_external_projection_with_certificate(
            &self,
            _source: &mut dyn FnMut() -> Result<Option<JvmExternalProjection>>,
            _cancelled: Box<dyn Fn() -> bool + Send + 'static>,
        ) -> Result<(JvmExternalPublication, Option<JvmExternalCertificate>)> {
            unimplemented!()
        }
        fn publish_python_runtime_providers(
            &self,
            _base_snapshot: &WorkspaceSnapshotId,
            _incarnation: WorkspaceProjectionIncarnation,
            _configuration_input: Option<PythonRuntimeConfigurationInput>,
            _evidence_digest: [u8; 32],
            _environments: Vec<PythonRuntimeEnvironmentInput>,
            _cancellation: &CancellationToken,
        ) -> Result<PythonRuntimeProviderPublication> {
            unimplemented!()
        }
        fn publish_python_runtime_providers_with_active_set(
            &self,
            _: &WorkspaceSnapshotId,
            _: WorkspaceProjectionIncarnation,
            _: Option<crate::workspace_inputs::WorkspaceConfigurationInput>,
            _: [u8; 32],
            _: Vec<PythonRuntimeEnvironmentInput>,
            _: Option<crate::store_active_models::SemanticPackActiveSet>,
            _: Option<i64>,
            _: &CancellationToken,
        ) -> Result<(
            PythonRuntimeProviderPublication,
            Option<crate::store_active_models::PublishedSemanticPackActiveSet>,
        )> {
            unimplemented!()
        }
        fn withdraw_python_runtime_providers_with_active_set(
            &self,
            _: &WorkspaceSnapshotId,
            _: WorkspaceProjectionIncarnation,
            _: Option<crate::store_active_models::SemanticPackActiveSet>,
            _: Option<i64>,
            _: &CancellationToken,
        ) -> Result<(
            PythonRuntimeProviderPublication,
            Option<crate::store_active_models::PublishedSemanticPackActiveSet>,
        )> {
            unimplemented!()
        }
        fn matches_python_runtime_recovery(
            &self,
            _: &PythonRuntimeProviderPublication,
        ) -> Result<bool> {
            unimplemented!()
        }
        fn python_selected_summary(
            &self,
            _snapshot: &WorkspaceSnapshotId,
            _profile: &PythonSummaryProfile,
        ) -> Result<Option<i64>> {
            unimplemented!()
        }
        fn reconcile_python_environment(
            &self,
            _snapshot: &WorkspaceSnapshotId,
            _profile: PythonSummaryProfile,
            _workspace_root: PythonWorkspaceRootReader,
            _cancellation: &CancellationToken,
        ) -> Result<PythonSummaryReceipt> {
            unimplemented!()
        }
        fn with_python_runtime_acquisition_read(
            &self,
            _acquisition_id: PythonRuntimeAcquisitionId,
            _selected_snapshot: &WorkspaceSnapshotId,
            read: &mut dyn FnMut(&dyn PythonRuntimeAcquisitionReadApi) -> Result<()>,
        ) -> Result<()> {
            for _ in 0..self.calls {
                read(self)?;
            }
            Ok(())
        }
    }
    impl PythonRuntimeAcquisitionReadApi for CallbackStore {
        fn python_runtime_declared_environment(
            &self,
            _environment_id: i64,
        ) -> Result<Option<(PythonDeclaredEnvironmentConfig, CsmiArtifactDigest)>> {
            unimplemented!()
        }
        fn python_runtime_environment_source_scope(&self, _environment: i64) -> Result<String> {
            unimplemented!()
        }
        fn python_runtime_artifacts_for_environment(
            &self,
            _environment: i64,
        ) -> Result<Vec<PythonRuntimeArtifactInventory>> {
            unimplemented!()
        }
        fn python_runtime_provider_lookup(
            &self,
            _source: &Path,
            _import: &str,
        ) -> Result<PythonRuntimeLookupRows> {
            unimplemented!()
        }
        fn python_runtime_artifact_member_inventory(
            &self,
            _artifact: i64,
        ) -> Result<Vec<PythonRuntimeArtifactMemberRow>> {
            unimplemented!()
        }
        fn python_runtime_scope_frontiers(
            &self,
            _environment: i64,
            _import: &str,
        ) -> Result<Vec<PythonRuntimeFrontierRow>> {
            unimplemented!()
        }
    }

    #[test]
    #[hardwon(
        "#15556: custom acquisition capabilities must report skipped or repeated callbacks as corrupt instead of panicking"
    )]
    fn acquisition_callback_cardinality_is_fallible() {
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("callback-test".into()),
            lang: "python".into(),
            generation: GenerationId::from_persisted(0),
            revision: 0,
        };
        for (calls, message) in [
            (0, "python runtime acquisition callback did not execute"),
            (
                2,
                "python runtime acquisition callback invoked more than once",
            ),
        ] {
            let error = read_python_runtime_acquisition(
                &CallbackStore { calls },
                PythonRuntimeAcquisitionId::from_raw(1),
                &snapshot,
                |_| Ok(42),
            )
            .unwrap_err();
            assert_eq!(error.kind(), StoreErrorKind::Corrupt);
            assert_eq!(error.to_string(), message);
        }
    }
}
