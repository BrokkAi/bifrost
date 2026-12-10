use super::{AnalyzerStore, GenerationId, Result, WorkspaceId, WorkspaceSnapshotId};
use brokk_bifrost_core::analyzer::pinned_reads::{
    NativeConfigurationOverlayAuthority, PinnedSelectionReads, PinnedSnapshotRef,
};
pub(crate) struct ConnectionPinnedSelectionReads<'a>(pub(crate) &'a super::CountedConnection<'a>);
fn owned(snapshot: PinnedSnapshotRef<'_>) -> WorkspaceSnapshotId {
    WorkspaceSnapshotId {
        workspace_id: WorkspaceId(snapshot.workspace_id.to_owned()),
        lang: snapshot.lang.to_owned(),
        generation: GenerationId::from_persisted(snapshot.generation),
        revision: snapshot.revision,
    }
}
impl PinnedSelectionReads for ConnectionPinnedSelectionReads<'_> {
    fn selected_module_name(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<String>> {
        AnalyzerStore::selected_module_name_with_conn(self.0, &owned(snapshot), rel_path)
    }
    fn selected_configuration_source(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        AnalyzerStore::selected_configuration_source_with_conn(self.0, &owned(snapshot), rel_path)
    }
    fn native_configuration_overlay_mismatch(
        &self,
        project: &dyn crate::analyzer::Project,
        snapshots: &[(&str, PinnedSnapshotRef<'_>)],
        storage_language: &str,
        language: crate::analyzer::Language,
        cancellation: &crate::CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority> {
        let snapshots = snapshots
            .iter()
            .map(|(lang, snapshot)| ((*lang).to_owned(), owned(*snapshot)))
            .collect();
        AnalyzerStore::native_configuration_overlay_mismatch_on_connection(
            self.0,
            project,
            &snapshots,
            storage_language,
            language,
            cancellation,
        )
    }
}

impl PinnedSelectionReads for super::ReaderGuard<'_> {
    fn selected_module_name(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<String>> {
        AnalyzerStore::selected_module_name_with_conn(
            &super::CountedConnection {
                conn: self,
                failures: self.selected_failure_counter,
            },
            &owned(snapshot),
            rel_path,
        )
    }
    fn selected_configuration_source(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        AnalyzerStore::selected_configuration_source_with_conn(
            &super::CountedConnection {
                conn: self,
                failures: self.selected_failure_counter,
            },
            &owned(snapshot),
            rel_path,
        )
    }
    fn native_configuration_overlay_mismatch(
        &self,
        project: &dyn crate::analyzer::Project,
        snapshots: &[(&str, PinnedSnapshotRef<'_>)],
        storage_language: &str,
        language: crate::analyzer::Language,
        cancellation: &crate::CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority> {
        let snapshots = snapshots
            .iter()
            .map(|(lang, snapshot)| ((*lang).to_owned(), owned(*snapshot)))
            .collect();
        AnalyzerStore::native_configuration_overlay_mismatch_on_connection(
            self,
            project,
            &snapshots,
            storage_language,
            language,
            cancellation,
        )
    }
}
