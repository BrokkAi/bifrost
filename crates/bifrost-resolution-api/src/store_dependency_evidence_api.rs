//! SQL-free contract for selected dependency-evidence overlay publication.
use crate::store_residual_api::EvidenceReadRecorder;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_semantic_model::analyzer::semantic_model::{
    DependencyEvidenceLocation, DependencyFileEvidence, ExternalDiscoveryRead,
};
use brokk_bifrost_store_api::{error::Result, snapshot::WorkspaceSnapshots};
use std::sync::Arc;

/// Each language that publishes static dependency evidence, by the snapshot
/// key its revisions are stored under. Java, Kotlin and Scala publish the
/// same JVM rows, as JavaScript and TypeScript publish the same npm rows; the
/// multi-language reader keeps one row per identity.
pub const PUBLISHING_LANGUAGES: [(&str, Language); 10] = [
    ("rust", Language::Rust),
    ("javascript", Language::JavaScript),
    ("typescript:ts", Language::TypeScript),
    ("csharp", Language::CSharp),
    ("go", Language::Go),
    ("ruby", Language::Ruby),
    ("php", Language::Php),
    ("java", Language::Java),
    ("kotlin", Language::Kotlin),
    ("scala", Language::Scala),
];

/// Whether `language` publishes static dependency evidence.
pub fn publishes_dependency_evidence(language: Language) -> bool {
    PUBLISHING_LANGUAGES
        .iter()
        .any(|(_, publishing)| *publishing == language)
}

/// A private lease on one overlay evidence publication. Dropping the last
/// handle reclaims the publication; the implementation owns that cleanup.
/// Its facts do not replace the disk-native configuration authority or
/// another request.
pub trait ScopedDependencyEvidenceGuard: std::fmt::Debug + Send + Sync {
    fn acquired_rust_configuration(
        &self,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Option<brokk_bifrost_rust::cargo_config::RustCargoConfiguration>>;
    fn cargo_acquisition_inputs_complete(&self) -> bool;
    fn cargo_external_reads(&self) -> &[ExternalDiscoveryRead];
    fn locations(
        &self,
        recorder: &dyn EvidenceReadRecorder,
    ) -> Result<Vec<(String, DependencyEvidenceLocation)>>;
    fn read(&self, recorder: &dyn EvidenceReadRecorder) -> Result<DependencyFileEvidence>;
}

/// Publishes dependency evidence for an analyzer whose project carries
/// unsaved overlay content. Called during analyzer admission or update,
/// never during seed execution; the publication is admission work, so its
/// reads are not project reads of any query (#2445).
pub trait AnalyzerStoreDependencyEvidenceApi: Send + Sync {
    fn publish_dependency_evidence_overlay_with_rust_refresh(
        self: Arc<Self>,
        snapshots: &WorkspaceSnapshots,
        project: &dyn Project,
        language: Language,
        force_rust_refresh: bool,
    ) -> Result<Option<Arc<dyn ScopedDependencyEvidenceGuard>>>;

    fn publish_dependency_evidence_overlay(
        self: Arc<Self>,
        snapshots: &WorkspaceSnapshots,
        project: &dyn Project,
        language: Language,
    ) -> Result<Option<Arc<dyn ScopedDependencyEvidenceGuard>>> {
        self.publish_dependency_evidence_overlay_with_rust_refresh(
            snapshots, project, language, false,
        )
    }
}
