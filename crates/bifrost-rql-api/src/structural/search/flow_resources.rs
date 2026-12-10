use super::guards::MatchGuardBindingSource;
use super::root_memo::TypeFlowRootMemo;
use crate::structural::identifier_typos::IdentifierTypoTable;
use brokk_bifrost_flow_api::value_flow::retention::ValueFlowRetentionScope;
use brokk_bifrost_flow_lib::engine::FlowWorkspaceState;
use std::sync::Arc;

/// Flow reuse resources for a query, optionally including one policy run's root memo.
/// Converting a workspace state alone deliberately supplies no run memo.
#[derive(Clone)]
pub struct SemanticFlowResources {
    value_flow_retention: Option<Arc<ValueFlowRetentionScope>>,
    state: FlowWorkspaceState,
    root_memo: Option<TypeFlowRootMemo>,
    /// The run's known identifier misspellings. Every execution that receives
    /// these resources reports against them unless its scope names its own.
    identifier_typos: Option<Arc<IdentifierTypoTable>>,
    guard_bindings: Option<Arc<dyn MatchGuardBindingSource>>,
}

impl SemanticFlowResources {
    pub fn from_workspace_state(state: &FlowWorkspaceState) -> Self {
        Self {
            value_flow_retention: brokk_bifrost_analysis::analyzer::current_outer_request()
                .and_then(|request| ValueFlowRetentionScope::current(&request)),
            state: state.clone(),
            root_memo: None,
            identifier_typos: None,
            guard_bindings: None,
        }
    }

    /// An already-bound request capability, safe to carry through read captures.
    /// Unscoped callers receive None rather than a fresh transient authority.
    pub fn value_flow_retention_scope(&self) -> Option<&Arc<ValueFlowRetentionScope>> {
        self.value_flow_retention.as_ref()
    }

    pub fn with_root_memo(mut self, memo: Option<TypeFlowRootMemo>) -> Self {
        self.root_memo = memo;
        self
    }

    /// Activate the run's typo table for every execution these resources serve.
    pub fn with_identifier_typos(mut self, typos: Option<Arc<IdentifierTypoTable>>) -> Self {
        self.identifier_typos = typos;
        self
    }

    pub fn with_guard_bindings(
        mut self,
        guard_bindings: Option<Arc<dyn MatchGuardBindingSource>>,
    ) -> Self {
        self.guard_bindings = guard_bindings;
        self
    }

    #[doc(hidden)]
    pub fn identifier_typos(&self) -> Option<&Arc<IdentifierTypoTable>> {
        self.identifier_typos.as_ref()
    }

    #[doc(hidden)]
    pub fn root_memo(&self) -> Option<&TypeFlowRootMemo> {
        self.root_memo.as_ref()
    }

    #[doc(hidden)]
    pub fn guard_bindings(&self) -> Option<&Arc<dyn MatchGuardBindingSource>> {
        self.guard_bindings.as_ref()
    }
}

impl From<&FlowWorkspaceState> for SemanticFlowResources {
    fn from(state: &FlowWorkspaceState) -> Self {
        Self::from_workspace_state(state)
    }
}

impl From<&SemanticFlowResources> for SemanticFlowResources {
    fn from(resources: &SemanticFlowResources) -> Self {
        resources.clone()
    }
}

impl std::ops::Deref for SemanticFlowResources {
    type Target = FlowWorkspaceState;
    fn deref(&self) -> &Self::Target {
        &self.state
    }
}
