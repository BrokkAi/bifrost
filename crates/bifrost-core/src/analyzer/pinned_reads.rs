//! Connection-neutral reads borrowed from a pinned store operation.
use super::{Language, project::Project, store_error::StoreError};
use crate::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct PinnedSnapshotRef<'a> {
    pub workspace_id: &'a str,
    pub lang: &'a str,
    pub generation: i64,
    pub revision: i64,
}

#[derive(Debug, Eq, PartialEq)]
#[doc(hidden)]
pub enum NativeConfigurationOverlayAuthority {
    Current,
    Mismatch(String),
    Cancelled,
}

#[doc(hidden)]
pub trait PinnedSelectionReads {
    fn selected_module_name(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<String>, StoreError>;
    fn selected_configuration_source(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<Option<Vec<u8>>, StoreError>;
    /// Whether the selected revision holds `rel_path` as unavailable
    /// configuration evidence. A reader without such evidence answers false.
    fn selected_configuration_unavailable(
        &self,
        snapshot: PinnedSnapshotRef<'_>,
        rel_path: &str,
    ) -> Result<bool, StoreError> {
        self.selected_configuration_unavailable_kind(snapshot, rel_path)
            .map(|kind| kind.is_some())
    }
    fn selected_configuration_unavailable_kind(
        &self,
        _snapshot: PinnedSnapshotRef<'_>,
        _rel_path: &str,
    ) -> Result<Option<super::project_reads::WorkspacePathKind>, StoreError> {
        Ok(None)
    }
    fn native_configuration_overlay_mismatch(
        &self,
        project: &dyn Project,
        snapshots: &[(&str, PinnedSnapshotRef<'_>)],
        storage_language: &str,
        language: Language,
        cancellation: &CancellationToken,
    ) -> Result<NativeConfigurationOverlayAuthority, StoreError>;
}
