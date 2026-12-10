//! Test-only activation of the synthetic `example.com/resfs` model packs.

use super::GoAnalyzer;
use brokk_bifrost_analysis::analyzer::semantic_model::{
    CatalogOptions, CompilerOptions, SemanticModelActivationControl, SemanticModelControlAction,
    SemanticModelControlScope, SemanticModelPackSelector, SemanticModelRuntimeOutcome,
    SemanticPackCatalog, SessionPackSource, SessionPackSourceKind, SourceFormat,
    acquire_active_semantic_models, compile_source,
};
use brokk_bifrost_core::cancellation::CancellationToken;

/// Publish the synthetic `example.com/resfs` declaration and summary packs on `go`.
#[track_caller]
pub(super) fn activate_resfs_model_packs(go: &GoAnalyzer) {
    let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
    let mut activation =
        brokk_bifrost_analysis::test_support::go_semantic_model_activation_request(None);
    for (id, bytes) in [
        (
            "test.9432.resfs-declarations",
            include_bytes!("../../../testdata/semantic-model-packs/9432-resfs-declarations.json")
                .as_slice(),
        ),
        (
            "test.9432.resfs-summary",
            include_bytes!("../../../testdata/semantic-model-packs/9432-resfs-summary.json")
                .as_slice(),
        ),
    ] {
        let compiled =
            compile_source(SourceFormat::Json, bytes, &CompilerOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &compiled,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: format!("test:{id}"),
                },
            )
            .unwrap();
        activation.controls.push(SemanticModelActivationControl {
            scope: SemanticModelControlScope::Workspace,
            action: SemanticModelControlAction::Enable,
            selector: SemanticModelPackSelector {
                pack_id: id.into(),
                version: None,
                manifest_digest: None,
            },
        });
    }
    let activated =
        acquire_active_semantic_models(go, &catalog, None, &activation, &CancellationToken::new());
    assert!(
        matches!(activated, SemanticModelRuntimeOutcome::Ready { .. }),
        "{activated:?}"
    );
}
