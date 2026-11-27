use crate::snapshot::WorkspaceSnapshotId;

/// A scalar handle. It is meaningful only together with the exact selected
/// snapshot passed to `with_python_runtime_acquisition`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeAcquisitionId(i64);

impl PythonRuntimeAcquisitionId {
    /// Construct the handle returned by a durable provider publication.
    #[doc(hidden)]
    pub fn from_raw(value: i64) -> Self {
        Self(value)
    }

    #[doc(hidden)]
    pub fn get(self) -> i64 {
        self.0
    }
}

/// The durable acquisition and the workspace revision produced by its
/// atomic publication.
#[derive(Clone, Debug, Eq, PartialEq)]
#[doc(hidden)]
pub struct PythonRuntimeProviderPublication {
    #[doc(hidden)]
    pub acquisition_id: PythonRuntimeAcquisitionId,
    #[doc(hidden)]
    pub snapshot: WorkspaceSnapshotId,
    /// Stable complete provider-input identity. Unlike acquisition_id this
    /// value is safe to include in semantic snapshot/cache identity.
    #[doc(hidden)]
    pub evidence_digest: [u8; 32],
}
