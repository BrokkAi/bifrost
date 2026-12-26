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
/// One bounded point lookup of the selected unavailable row for `rel_path`.
/// A language that does not track unavailable configuration answers false
/// before any statement is prepared.
fn selected_configuration_unavailable_kind_with_conn(
    conn: &super::CountedConnection<'_>,
    snapshot: PinnedSnapshotRef<'_>,
    rel_path: &str,
) -> Result<Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    use brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationCause;
    if !super::workspace_inputs::tracks_unavailable_configuration(snapshot.lang) {
        return Ok(None);
    }
    super::workspace_inputs::read_selected_unavailable_configuration_for_path(
        conn,
        &owned(snapshot),
        rel_path,
    )
    .inspect_err(|error| {
        if !error.is_cancelled() {
            conn.failures.bump();
        }
    })
    .map(|cause| {
        cause.map(|cause| match cause {
            UnavailableConfigurationCause::Refused => WorkspacePathKind::Refused,
            UnavailableConfigurationCause::NonRegular => WorkspacePathKind::Other,
            UnavailableConfigurationCause::Indeterminate
            | UnavailableConfigurationCause::ReadUnavailable => WorkspacePathKind::Indeterminate,
            UnavailableConfigurationCause::Oversized => WorkspacePathKind::File,
        })
    })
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
    fn selected_configuration_unavailable_kind(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>> {
        selected_configuration_unavailable_kind_with_conn(self.0, snapshot, rel_path)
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
    fn selected_configuration_unavailable_kind(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind>> {
        selected_configuration_unavailable_kind_with_conn(
            &super::CountedConnection {
                conn: self,
                failures: self.selected_failure_counter,
            },
            snapshot,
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
