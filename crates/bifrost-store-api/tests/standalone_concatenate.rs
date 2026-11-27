use brokk_bifrost_store_api::resolution::{
    BindingNodeId, EndpointSignature, PartialPath, ResolutionCompletion, ResolutionDiagnostics,
    StackPattern, register_resolution_diagnostics, resolution_diagnostics,
};

struct FirstProvider;

impl ResolutionDiagnostics for FirstProvider {
    fn recording(&self) -> bool {
        true
    }

    fn native_rejection_projection_active(&self) -> bool {
        false
    }
}

struct CompetingProvider;

impl ResolutionDiagnostics for CompetingProvider {
    fn recording(&self) -> bool {
        false
    }

    fn native_rejection_projection_active(&self) -> bool {
        true
    }
}

static FIRST_PROVIDER: FirstProvider = FirstProvider;
static COMPETING_PROVIDER: CompetingProvider = CompetingProvider;

#[test]
fn partial_path_concatenates_without_engine_or_store_linkage() {
    assert!(!resolution_diagnostics().recording());
    assert!(!resolution_diagnostics().native_rejection_projection_active());

    let endpoint = EndpointSignature::new(
        BindingNodeId::universal_root(),
        StackPattern::closed(Vec::new()),
        StackPattern::closed(Vec::new()),
    );
    let left = PartialPath::new(
        endpoint.clone(),
        endpoint.clone(),
        Vec::new(),
        Vec::new(),
        ResolutionCompletion::Complete,
    );
    let right = PartialPath::new(
        endpoint.clone(),
        endpoint,
        Vec::new(),
        Vec::new(),
        ResolutionCompletion::Complete,
    );

    assert!(left.concatenate(&right).is_ok());

    register_resolution_diagnostics(&FIRST_PROVIDER);
    register_resolution_diagnostics(&FIRST_PROVIDER);
    assert!(resolution_diagnostics().recording());

    let conflict = std::panic::catch_unwind(|| {
        register_resolution_diagnostics(&COMPETING_PROVIDER);
    });
    assert!(conflict.is_err());
}
