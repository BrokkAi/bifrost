#![cfg(feature = "test-support")]
//! Compare the structural-index census and identity with full facts on real trees.

use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::LanguageAdapter;
use brokk_bifrost_analysis::analyzer::semantic::structural_identity::{
    StructuralNodeIndex, StructuralNodeIndexOutcome,
};
use brokk_bifrost_analysis::analyzer::semantic::{ContentIdentity, SemanticBudget, StableDigest};
use brokk_bifrost_analysis::analyzer::structural::extract::extract_file_facts;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
    PreparedSyntaxPreparation, prepare_exact_syntax_tree,
};
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource};
use brokk_bifrost_core::analyzer::structural::spec::{EmbeddedSyntaxForest, StructuralSpec};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_language_registry as _;
use brokk_bifrost_python_analysis::analyzer::python::adapter::PythonAdapter;
use brokk_bifrost_rust_analysis::analyzer::rust::adapter::RustAdapter;

fn compare(
    adapter: &impl LanguageAdapter,
    spec: &dyn StructuralSpec,
    path: &str,
    source: &str,
    expect_error: bool,
    expect_embedded: bool,
) {
    let file = ProjectFile::new(std::env::temp_dir(), path);
    let prepared = match prepare_exact_syntax_tree(
        adapter,
        &file,
        PreparedSyntaxSource::Exact(Arc::from(source)),
        PreparedSourceOrigin::Disk,
        None,
        std::time::Instant::now() + std::time::Duration::from_secs(600),
    ) {
        PreparedSyntaxPreparation::Complete(Some(tree)) => tree,
        _ => panic!("fixture parses"),
    };
    assert_eq!(prepared.tree().root_node().has_error(), expect_error);
    let cancellation = CancellationToken::default();
    let forest = EmbeddedSyntaxForest::parse(
        spec,
        prepared.tree().root_node(),
        prepared.source(),
        usize::MAX,
        Some(&cancellation),
    )
    .unwrap();
    assert_eq!(!forest.trees().is_empty(), expect_embedded);
    let old = extract_file_facts(spec, &adapter.parser_language_for_file(&file), source)
        .expect("full facts")
        .with_parse_identity(prepared.dialect().language(), prepared.parse_variant());
    let expected_content = ContentIdentity::from_source_digest(
        StableDigest::from_array(prepared.source_sha256()),
        prepared.dialect().language(),
        prepared.parse_variant(),
    );
    assert_eq!(old.source_identity(), expected_content);
    let (index, work_items) = match StructuralNodeIndex::for_source_with_forest(
        spec,
        &prepared,
        &forest,
        usize::MAX,
        &SemanticBudget::producer(),
        &cancellation,
        None,
    )
    .unwrap()
    {
        StructuralNodeIndexOutcome::Complete { index, work_items } => (index, work_items),
        _ => panic!("index completes"),
    };
    assert_eq!(work_items, old.work_item_count());
    let mut stack = vec![prepared.tree().root_node()];
    let identity = loop {
        let node = stack.pop().expect("fixture has a normalized node");
        if let Some(identity) = index.identity(node) {
            break identity;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    };
    assert_eq!(identity.content(), expected_content);
}

#[test]
fn index_rows_match_full_facts_for_normal_recovery_and_embedded_syntax() {
    let py_file = ProjectFile::new(std::env::temp_dir(), "normal.py");
    let python = PythonAdapter::for_test_file(&py_file);
    let py_spec = &brokk_bifrost_python::structural::PYTHON_STRUCTURAL_SPEC;
    compare(
        &python,
        py_spec,
        "normal.py",
        "def f(x):\n    return x + 1\n",
        false,
        false,
    );
    compare(
        &python,
        py_spec,
        "error.py",
        "def f(:\n    return 1\n",
        true,
        false,
    );
    compare(
        &RustAdapter::for_tests(),
        &brokk_bifrost_rust::structural::RUST_STRUCTURAL_SPEC,
        "embedded.rs",
        "fn f(x: i32) { println!(\"value {x}\"); }\n",
        false,
        true,
    );
}
