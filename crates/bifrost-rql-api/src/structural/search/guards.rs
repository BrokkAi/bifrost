use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
use brokk_bifrost_core::cancellation::CancellationToken;
use std::sync::Arc;
/// Per-procedure guard bindings supplied to relation-producing Match queries.
pub trait MatchGuardBindingSource: Send + Sync {
    fn bindings_for_procedure(
        &self,
        workspace: &WorkspaceAnalyzer,
        cancellation: &CancellationToken,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
    ) -> Result<brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::CompiledGuardBindings, String>;
}

/// Non-global registry of producer-owned Match guard removal vocabularies, keyed by relation ID.
#[derive(Default, Clone)]
pub struct GuardRemovalVocabularyRegistry {
    vocabularies: std::collections::BTreeMap<
        &'static str,
        Arc<dyn brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardRemovalVocabulary>,
    >,
}

impl std::fmt::Debug for GuardRemovalVocabularyRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardRemovalVocabularyRegistry")
            .field("producers", &self.vocabularies.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl GuardRemovalVocabularyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &mut self,
        vocabulary: Arc<dyn brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardRemovalVocabulary>,
    ) {
        self.vocabularies
            .insert(vocabulary.producer_id(), vocabulary);
    }

    pub fn get(
        &self,
        producer_id: &str,
    ) -> Option<&Arc<dyn brokk_bifrost_analysis::analyzer::semantic::partial_flow::guard_bindings::GuardRemovalVocabulary>>{
        self.vocabularies.get(producer_id)
    }
}
