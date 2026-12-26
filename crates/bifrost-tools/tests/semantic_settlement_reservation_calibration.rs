#![cfg(all(feature = "test-support", target_os = "linux"))]
//! Measure settled batch lowering and freeze against the counting allocator.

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
fn settled_batch_lowering_and_freeze_cover_measured_peak() {
    let file = ProjectFile::new(std::env::temp_dir(), "settled_small.rs");
    let source: Arc<str> = Arc::from(
        (0..40)
            .map(|i| format!("fn tiny_{i}(x: u32) -> u32 {{ x }}\n"))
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
    let content = ContentIdentity::from_digest(StableDigest::from_array(prepared.source_sha256()));
    let key = semantic_artifact_key_from_content(
        &file,
        prepared.dialect(),
        content,
        None,
        RustSemanticLowerer.identity(),
    )
    .unwrap();
    let cancellation = CancellationToken::default();
    let owner = RetentionBudget::new(64 * 1024 * 1024);
    // Warm one-time static/interner tables before measuring.
    if let SemanticOutcome::Complete { value, .. } = RustSemanticLowerer
        .lower(
            &file,
            &prepared,
            &SemanticBudget::producer(),
            &cancellation,
            &owner,
        )
        .unwrap()
    {
        drop(
            SemanticArtifact::try_new(key.clone(), RustSemanticLowerer.capabilities(), value)
                .unwrap(),
        );
    }

    let memory = ExecutionMemoryBudget::unlimited();
    let mut budget = SemanticBudget::producer().with_execution_memory(memory.clone());
    let scope = budget.construction_scope();
    let (usable_before, jemalloc_before) = reset_high_water();
    let parts = match RustSemanticLowerer
        .lower(&file, &prepared, &budget, &cancellation, &owner)
        .unwrap()
    {
        SemanticOutcome::Complete { value, .. } => value,
        _ => panic!("fixture lowers completely"),
    };
    let (usable_lower, jemalloc_lower) = high_water_bytes();
    let lower_usable = usable_lower - usable_before;
    let lower_jemalloc = jemalloc_lower - jemalloc_before;
    let lower_reserved = memory.local_peak_bytes();
    assert!(lower_usable > 0 && lower_jemalloc > 0);
    assert!(
        lower_usable as usize <= lower_reserved,
        "lower usable={lower_usable} reserved={lower_reserved}"
    );
    assert!(
        lower_jemalloc as usize <= lower_reserved,
        "lower jemalloc={lower_jemalloc} reserved={lower_reserved}"
    );
    let mut artifact = SemanticArtifact::try_new_with_budget(
        key,
        RustSemanticLowerer.capabilities(),
        parts,
        &mut budget,
        &cancellation,
    )
    .unwrap();
    let (usable_peak, jemalloc_peak) = high_water_bytes();
    let total_usable = usable_peak - usable_before;
    let total_jemalloc = jemalloc_peak - jemalloc_before;
    let total_reserved = memory.local_peak_bytes();
    assert!(total_usable > 0 && total_jemalloc > 0);
    assert!(
        total_usable as usize <= total_reserved,
        "freeze usable={total_usable} reserved={total_reserved}"
    );
    assert!(
        total_jemalloc as usize <= total_reserved,
        "freeze jemalloc={total_jemalloc} reserved={total_reserved}"
    );
    scope.hand_over(&mut artifact).unwrap();
    drop(artifact);
    drop(scope);
    assert_eq!(memory.local_live_bytes(), 0);
}
