use crate::engine::{engine, handle::BackendArc};

/// One policy run's bounded, single-flight memo. Never retain this in
/// FlowWorkspaceState: a service reuses that state across requests.
///
/// The cache behind it is backend state. Clones share it, exactly as the
/// cache's own `Clone` shares its internal allocations.
#[derive(Clone, Debug)]
pub struct TypeFlowRootMemo(BackendArc);

impl TypeFlowRootMemo {
    #[doc(hidden)]
    pub fn from_backend(backend: BackendArc) -> Self {
        Self(backend)
    }

    #[doc(hidden)]
    pub fn backend(&self) -> &BackendArc {
        &self.0
    }
}

impl Default for TypeFlowRootMemo {
    fn default() -> Self {
        engine().new_type_flow_root_memo()
    }
}
