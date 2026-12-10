#![cfg(all(feature = "test-support", target_os = "linux"))]
//! Measure validation and freeze while its admitted scratch and indexes overlap.

use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::semantic::service::ProgramSemanticsLowerer;
use brokk_bifrost_analysis::analyzer::semantic::{
    ContentIdentity, SemanticArtifact, SemanticBudget, SemanticOutcome, StableDigest,
};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    PreparedSyntaxPreparation, prepare_exact_syntax_tree,
};
use brokk_bifrost_core::allocation_size::counting::{
    CountingSystem, high_water_bytes, reset_high_water,
};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
use brokk_bifrost_core::retention_budget::RetentionBudget;
use brokk_bifrost_language_registry as _;
use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;
use brokk_bifrost_rust_analysis::analyzer::rust::semantic::RustSemanticLowerer;
use brokk_bifrost_semantic::analyzer::semantic::service::semantic_artifact_key_from_content;

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

#[test]
fn validation_and_freeze_reservations_cover_measured_peak() {
    let file = ProjectFile::new(std::env::temp_dir(), "validation.rs");
    let source: Arc<str> = Arc::from(
        (0..40)
            .map(|i| {
                format!(
                    "fn f{i}(mut x: u32) -> u32 {{ while x > 0 {{ if x % 2 == 0 {{ x -= 1; }} else {{ x -= 2; }} }} x }}\n"
                )
            })
            .collect::<String>(),
    );
    let prepared = match prepare_exact_syntax_tree(
        &RustAdapter::for_tests(),
        &file,
        PreparedSyntaxSource::Exact(source),
        PreparedSourceOrigin::Disk,
        None,
        std::time::Instant::now() + std::time::Duration::from_secs(600),
    ) {
        PreparedSyntaxPreparation::Complete(Some(tree)) => tree,
        _ => panic!("fixture parses"),
    };
    let cancellation = CancellationToken::default();
    let owner = RetentionBudget::new(64 * 1024 * 1024);
    let parts = match RustSemanticLowerer
        .lower(
            &file,
            &prepared,
            &SemanticBudget::producer(),
            &cancellation,
            &owner,
        )
        .unwrap()
    {
        SemanticOutcome::Complete { value, .. } => value,
        _ => panic!("fixture lowers completely"),
    };
    let content = ContentIdentity::from_digest(StableDigest::from_array(prepared.source_sha256()));
    let key = semantic_artifact_key_from_content(
        &file,
        prepared.dialect(),
        content,
        None,
        RustSemanticLowerer.identity(),
    )
    .unwrap();
    drop(
        SemanticArtifact::try_new(
            key.clone(),
            RustSemanticLowerer.capabilities(),
            parts.clone(),
        )
        .unwrap(),
    );

    let memory = ExecutionMemoryBudget::unlimited();
    let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
    let scope = budget.construction_scope();
    let (usable_before, jemalloc_before) = reset_high_water();
    let mut artifact = SemanticArtifact::try_new_with_budget(
        key,
        RustSemanticLowerer.capabilities(),
        parts,
        &mut budget,
        &cancellation,
    )
    .unwrap();
    let (usable_peak, jemalloc_peak) = high_water_bytes();
    let usable = usable_peak - usable_before;
    let jemalloc = jemalloc_peak - jemalloc_before;
    let reserved = memory.local_peak_bytes();
    println!(
        "validation usable={usable} jemalloc={jemalloc} reserved={reserved} indexes={} work={:?}",
        memory.local_live_bytes(),
        artifact.work()
    );
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= reserved,
        "usable={usable} reserved={reserved}"
    );
    assert!(
        jemalloc as usize <= reserved,
        "jemalloc={jemalloc} reserved={reserved}"
    );

    // Weighing the retained rows builds separate identity tables while the
    // artifact indexes remain live. Measure that publication stage itself.
    let (usable_before, jemalloc_before) = reset_high_water();
    let weighing = artifact.reserve_publication_scratch(&budget).unwrap();
    let weighing_reserved = weighing.bytes();
    artifact.charge_published_root(&owner);
    let (usable_peak, jemalloc_peak) = high_water_bytes();
    let usable = usable_peak - usable_before;
    let jemalloc = jemalloc_peak - jemalloc_before;
    println!("weighing usable={usable} jemalloc={jemalloc} reserved={weighing_reserved}");
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= weighing_reserved,
        "usable={usable} reserved={weighing_reserved}"
    );
    assert!(
        jemalloc as usize <= weighing_reserved,
        "jemalloc={jemalloc} reserved={weighing_reserved}"
    );
    drop(weighing);
    scope.hand_over(&mut artifact).unwrap();
    drop(artifact);
    drop(scope);
    assert_eq!(memory.local_live_bytes(), 0);
}

#[test]
fn cleanup_construction_reservations_cover_measured_peak() {
    use brokk_bifrost_analysis::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, EvidenceId,
        MemoryLocationId, ProcedureId, ProcedureKind, ProcedureSemanticsParts, SemanticLanguage,
        SemanticLocator, SemanticPlace, SemanticRole, SourceAnchor, SourceMappingId,
        SourcePosition, SourceSpan, WorkspaceMountId, WorkspaceRelativePath,
    };
    use brokk_bifrost_semantic::analyzer::semantic::cfg::{
        CleanupRegionId, ScopeBinding, ScopeCleanupAction,
    };
    use brokk_bifrost_semantic::analyzer::semantic::lowering::ProcedureLoweringSession;

    let start = SourcePosition::new(0, 0, 0);
    let end = SourcePosition::new(1, 0, 1);
    let anchor = SourceAnchor::new(SourceSpan::new(start, end).unwrap(), 0);
    let declaration = DeclarationLocator::new(vec![
        DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0).unwrap(),
    ])
    .unwrap();
    let locator = SemanticLocator::new(
        WorkspaceMountId::hash_bytes(b"cleanup-calibration"),
        WorkspaceRelativePath::new("fixture.rs").unwrap(),
        SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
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
    let memory = ExecutionMemoryBudget::unlimited();
    let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
    let scope = budget.construction_scope();
    let cancellation = CancellationToken::default();
    let mut started = ProcedureLoweringSession::start(parts, &budget, &cancellation).unwrap();
    let before = memory.local_live_bytes();
    let (usable_before, jemalloc_before) = reset_high_water();
    let place = SemanticPlace::MemoryLocation(MemoryLocationId::new(0));
    let mut parent = started.function_scope;
    for index in 0..40 {
        parent = started
            .builder
            .push_scope(
                Some(parent),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(index),
                },
            )
            .unwrap();
        started
            .builder
            .register_scope_cleanup_action(
                parent,
                ScopeCleanupAction::ScopeEnd {
                    place: place.clone(),
                    source: SourceMappingId::new(0),
                    evidence: EvidenceId::new(0),
                },
            )
            .unwrap();
    }
    let segment = started
        .builder
        .capture_cleanup_segment(parent, Some(started.function_scope))
        .unwrap();
    started
        .builder
        .filter_cleanup_gap_segment(segment, true, |_| true)
        .unwrap();
    assert!(
        started
            .builder
            .resolve_cancellation(parent, started.exceptional_exit, &[place])
            .unwrap()
            .is_some()
    );
    let (parts, _) = started.builder.finish_with_work(&cancellation).unwrap();
    let (usable_peak, jemalloc_peak) = high_water_bytes();
    let usable = usable_peak - usable_before;
    let jemalloc = jemalloc_peak - jemalloc_before;
    let reserved = memory.local_peak_bytes().saturating_sub(before);
    println!("cleanup usable={usable} jemalloc={jemalloc} reserved={reserved}");
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= reserved,
        "usable={usable} reserved={reserved}"
    );
    assert!(
        jemalloc as usize <= reserved,
        "jemalloc={jemalloc} reserved={reserved}"
    );
    drop(parts);
    drop(scope);
    assert_eq!(memory.local_live_bytes(), 0);
}
