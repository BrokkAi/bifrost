#![cfg(all(feature = "test-support", target_os = "linux"))]
//! Compare the structural node-index reservation with its actual live heap.
//! This binary has one test, so no other test contributes allocator traffic.

use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::semantic::SemanticBudget;
use brokk_bifrost_analysis::analyzer::semantic::structural_identity::{
    StructuralNodeIndex, StructuralNodeIndexOutcome,
};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    PreparedSyntaxPreparation, prepare_exact_syntax_tree,
};
use brokk_bifrost_core::allocation_size::counting::{
    CountingSystem, live_jemalloc_bytes, live_usable_bytes,
};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;
// Linked for its language-support registration.
use brokk_bifrost_language_registry as _;

#[global_allocator]
static ALLOCATOR: CountingSystem = CountingSystem;

#[test]
fn structural_node_index_reservation_covers_live_map_allocation() {
    let file = ProjectFile::new(std::env::temp_dir(), "index.py");
    let source: Arc<str> = Arc::from(format!("def f():\n{}", "    x = 1\n".repeat(500)));
    let adapter = PythonAdapter::for_test_file(&file);
    let prepared = match prepare_exact_syntax_tree(
        &adapter,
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
    let build = |budget: &SemanticBudget| match StructuralNodeIndex::for_source(
        &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC,
        &prepared,
        usize::MAX,
        budget,
        &cancellation,
    )
    .unwrap()
    {
        StructuralNodeIndexOutcome::Complete { index, .. } => index,
        _ => panic!("fixture index completes"),
    };
    drop(build(&SemanticBudget::producer()));
    let memory = ExecutionMemoryBudget::unlimited();
    let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
    let usable_before = live_usable_bytes();
    let jemalloc_before = live_jemalloc_bytes();
    let index = build(&budget);
    let usable = live_usable_bytes() - usable_before;
    let jemalloc = live_jemalloc_bytes() - jemalloc_before;
    let reserved = memory.local_live_bytes();
    println!("index map usable={usable} jemalloc={jemalloc} reserved={reserved}");
    assert!(usable > 0 && jemalloc > 0);
    assert!(
        usable as usize <= reserved,
        "usable={usable} reserved={reserved}"
    );
    assert!(
        jemalloc as usize <= reserved,
        "jemalloc={jemalloc} reserved={reserved}"
    );
    drop(index);
}
