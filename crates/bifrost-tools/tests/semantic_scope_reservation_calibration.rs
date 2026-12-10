#![cfg(all(feature = "test-support", target_os = "linux"))]
//! Compare labeled scope-frame reservations with their live heap allocations.

use brokk_bifrost_analysis::analyzer::semantic::cfg::ScopeBinding;
use brokk_bifrost_analysis::analyzer::semantic::lowering::ProcedureLoweringSession;
use brokk_bifrost_analysis::analyzer::semantic::{
    ControlEdgeKind, DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, EvidenceId,
    ProcedureId, ProcedureKind, ProcedureSemanticsParts, SemanticBudget, SemanticLanguage,
    SemanticLocator, SemanticRole, SourceAnchor, SourceMappingId, SourcePosition, SourceSpan,
    WorkspaceMountId, WorkspaceRelativePath,
};
use brokk_bifrost_core::allocation_size::counting::{
    CountingSystem, live_jemalloc_bytes, live_usable_bytes,
};
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
use brokk_bifrost_language_registry as _;

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

#[test]
fn labeled_scope_reservation_covers_its_live_heap() {
    let begin = SourcePosition::new(0, 0, 0);
    let end = SourcePosition::new(1, 0, 1);
    let anchor = SourceAnchor::new(SourceSpan::new(begin, end).unwrap(), 0);
    let declaration = DeclarationLocator::new(vec![
        DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0).unwrap(),
    ])
    .unwrap();
    let locator = SemanticLocator::new(
        WorkspaceMountId::hash_bytes(b"scope-allocation"),
        WorkspaceRelativePath::new("fixture.py").unwrap(),
        SemanticLanguage::Standard(Language::Python),
        declaration,
        SemanticRole::Procedure,
        anchor,
    );
    let parts = ProcedureSemanticsParts::new(
        ProcedureId::new(0),
        locator,
        ProcedureKind::Function,
        SourceMappingId::new(0),
        EvidenceId::new(0),
        ProcedureSemanticsParts::may_replace_properties(),
    );
    let cancellation = CancellationToken::default();
    let memory = ExecutionMemoryBudget::unlimited();
    let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
    let mut start = ProcedureLoweringSession::start(parts, &budget, &cancellation).unwrap();
    let usable_before = live_usable_bytes();
    let jemalloc_before = live_jemalloc_bytes();
    let reserved_before = memory.local_live_bytes();
    start
        .builder
        .push_scope(
            Some(start.function_scope),
            ScopeBinding::Breakable {
                label: Some("x".repeat(8192).into_boxed_str()),
                accepts_unlabeled: false,
                break_target: start.normal_exit,
                break_edge_kind: ControlEdgeKind::Normal,
            },
        )
        .unwrap();
    let usable = live_usable_bytes() - usable_before;
    let jemalloc = live_jemalloc_bytes() - jemalloc_before;
    let reserved = memory.local_live_bytes() - reserved_before;
    println!("labeled scope usable={usable} jemalloc={jemalloc} reserved={reserved}");
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= reserved,
        "usable={usable} reserved={reserved}"
    );
    assert!(
        jemalloc as usize <= reserved,
        "jemalloc={jemalloc} reserved={reserved}"
    );
    drop(start);
    assert_eq!(memory.local_live_bytes(), 0);
}
