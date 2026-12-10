//! Concrete forwarding for SQL-free dependency-evidence overlay publication.
use super::dependency_file_evidence::{self, ScopedDependencyEvidence};
use super::{AnalyzerStore, Result, WorkspaceSnapshots};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_resolution::store_dependency_evidence_api::{
    AnalyzerStoreDependencyEvidenceApi, ScopedDependencyEvidenceGuard,
};
use brokk_bifrost_resolution::store_residual_api::EvidenceReadRecorder;
use brokk_bifrost_semantic_model::analyzer::semantic_model::{
    DependencyEvidenceLocation, DependencyFileEvidence, ExternalDiscoveryRead,
};
use std::sync::Arc;

impl ScopedDependencyEvidenceGuard for ScopedDependencyEvidence {
    fn acquired_rust_configuration(
        &self,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>> {
        ScopedDependencyEvidence::acquired_rust_configuration(self, recorder)
    }
    fn cargo_acquisition_inputs_complete(&self) -> bool {
        ScopedDependencyEvidence::cargo_acquisition_inputs_complete(self)
    }
    fn cargo_external_reads(&self) -> &[ExternalDiscoveryRead] {
        ScopedDependencyEvidence::cargo_external_reads(self)
    }
    fn locations(
        &self,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Vec<(String, DependencyEvidenceLocation)>> {
        ScopedDependencyEvidence::locations(self, recorder)
    }
    fn read(&self, recorder: &dyn EvidenceReadRecorder) -> Result<DependencyFileEvidence> {
        ScopedDependencyEvidence::read(self, recorder)
    }
}

impl AnalyzerStoreDependencyEvidenceApi for AnalyzerStore {
    fn publish_dependency_evidence_overlay_with_rust_refresh(
        self: Arc<Self>,
        snapshots: &WorkspaceSnapshots,
        project: &dyn Project,
        language: Language,
        force_rust_refresh: bool,
    ) -> Result<Option<Arc<dyn ScopedDependencyEvidenceGuard>>> {
        Ok(dependency_file_evidence::publish_overlay_with_rust_refresh(
            &self,
            snapshots,
            project,
            language,
            force_rust_refresh,
        )?
        .map(|guard| guard as Arc<dyn ScopedDependencyEvidenceGuard>))
    }
}
