use brokk_bifrost_analysis::analyzer::Language;
use brokk_bifrost_analysis::analyzer::semantic::{
    DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, SemanticBudget,
    SemanticBudgetExceeded, SemanticLanguage, SemanticLocator, SemanticRole, SemanticWork,
    SourceAnchor, SourceSpan, WorkspaceMountId, WorkspaceRelativePath,
};

pub(crate) fn function_locator(
    mount: &str,
    path: &str,
    language: Language,
    role: SemanticRole,
    name: &str,
    span: SourceSpan,
) -> SemanticLocator {
    let anchor = SourceAnchor::new(span, 0);
    SemanticLocator::new(
        WorkspaceMountId::hash_bytes(mount),
        WorkspaceRelativePath::new(path).unwrap(),
        SemanticLanguage::Standard(language),
        DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, name, anchor, 0).unwrap(),
        ])
        .unwrap(),
        role,
        anchor,
    )
}

pub(crate) fn procedure_budget_error(limit: usize, attempted: usize) -> SemanticBudgetExceeded {
    let mut limits = SemanticBudget::default().limits();
    limits.procedures = limit;
    SemanticBudget::new(limits)
        .expect("positive procedure budget")
        .check_admission(SemanticWork {
            procedures: attempted,
            ..SemanticWork::default()
        })
        .expect_err("procedure budget should be exceeded")
}

/// Ensure the persisted semantic IR these direct-composition fixtures read.
///
/// A2's guard assertions fail loudly when a test bypasses the coordinator's
/// choke point, so every fixture that calls `materialize_program_semantics` or
/// a composition provider itself prepares the IR first. Ephemeral workspaces
/// publish into their own in-memory store.
pub(crate) fn ensure_test_semantic_ir(
    workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
) {
    let languages = workspace
        .analyzer()
        .languages()
        .into_iter()
        .collect::<Vec<_>>();
    let cancellation = brokk_bifrost_analysis::analyzer::semantic::CancellationToken::default();
    match workspace.ensure_resolution_for_languages(&languages, &cancellation, &cancellation) {
        Ok(brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)) => {}
        other => panic!("fixture resolution was not ready: {other:?}"),
    }
    match workspace.ensure_semantic_ir_for_languages(&languages, &cancellation, &cancellation) {
        Ok(brokk_bifrost_analysis::analyzer::SemanticIrEnsureOutcome::Ready(_)) => {}
        other => panic!("fixture semantic IR was not ready: {other:?}"),
    }
}
