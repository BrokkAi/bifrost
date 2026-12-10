//! Declaration index candidate sets, ordering and row merging.

use super::{CodeUnit, CodeUnitType, ProjectFile, TreeSitterAnalyzer};
use crate::analyzer::Language;
use crate::analyzer::tree_sitter_analyzer::{LanguageAdapter, ParsedFile};
use crate::hash::HashSet;
use brokk_bifrost_store::analyzer::store::StoreLanguageAdapter;

struct TestAdapter;

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18640+38ac5b5b2b51: request-wide domains retained dead clone owners"
)]
fn retained_domain_prunes_sequential_analyzer_clones() {
    use crate::analyzer::{AnalyzerQueryScope, FileSetProject, MultiAnalyzer};
    use std::sync::Arc;
    let _rules =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let root = tempfile::tempdir().unwrap();
    let analyzer =
        TreeSitterAnalyzer::new(Arc::new(FileSetProject::new(root.path(), [])), TestAdapter);
    let scope_analyzer = MultiAnalyzer::default();
    {
        let _fill = AnalyzerQueryScope::for_retained_fill(&scope_analyzer);
        drop(analyzer.query_read_cache_lock());
        for _ in 0..300 {
            let clone = analyzer.clone();
            drop(clone.query_read_cache_lock());
            assert_eq!(clone.retained_fill_domain_count_for_test(), 1);
        }
        assert_eq!(analyzer.retained_fill_domain_count_for_test(), 1);
    }
    assert_eq!(analyzer.retained_fill_domain_count_for_test(), 0);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18640: live owner limit panicked while locked and aborted domain retirement"
)]
fn retained_domain_live_limit_and_poisoned_cache_retire() {
    use crate::analyzer::{AnalyzerQueryScope, FileSetProject, MultiAnalyzer};
    use std::sync::Arc;
    let _rules =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let root = tempfile::tempdir().unwrap();
    let analyzer =
        TreeSitterAnalyzer::new(Arc::new(FileSetProject::new(root.path(), [])), TestAdapter);
    let scope_analyzer = MultiAnalyzer::default();
    let clones: Vec<_> = (0..257).map(|_| analyzer.clone()).collect();
    {
        let _fill = AnalyzerQueryScope::for_retained_fill(&scope_analyzer);
        for clone in &clones[..256] {
            drop(clone.query_read_cache_lock());
        }
        let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(clones[256].query_read_cache_lock());
        }))
        .unwrap_err();
        let message = error.downcast_ref::<String>().unwrap();
        assert!(
            message.contains("257 live owners, 257 total registrations"),
            "{message}"
        );
        let cache = Arc::clone(&clones[0].query_read_cache);
        assert!(
            std::thread::spawn(move || {
                let _guard = cache.write().unwrap();
                panic!("poison cache");
            })
            .join()
            .is_err()
        );
    }
    for clone in &clones {
        let cache = clone
            .query_read_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        assert!(cache.domains.is_empty());
    }
}

impl StoreLanguageAdapter for TestAdapter {
    // Test adapter.
    fn language(&self) -> Language {
        Language::Python
    }
}

impl LanguageAdapter for TestAdapter {
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            literals: &[],
            interpolations: &[],
            composites: &[],
        }
    }
    fn query_directory(&self) -> &'static str {
        "python"
    }

    fn file_extension(&self) -> &'static str {
        "py"
    }

    fn parse_file(
        &self,
        _file: &ProjectFile,
        _source: &str,
        _tree: &tree_sitter::Tree,
    ) -> ParsedFile {
        unimplemented!()
    }
}

fn file(path: &str) -> ProjectFile {
    let root = if cfg!(windows) {
        r"C:\workspace"
    } else {
        "/workspace"
    };
    ProjectFile::new(root, path)
}

fn unit(path: &str, name: &str) -> CodeUnit {
    CodeUnit::new(file(path), CodeUnitType::Class, "pkg", name)
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14723: a contained live-source refusal returned the regular file's staged OID"
)]
fn live_source_refusal_does_not_fall_back_to_git_index() {
    use crate::analyzer::FileSetProject;
    use std::path::Path;
    use std::sync::Arc;

    let _rules =
        crate::analyzer::languages::neutral_fixture::neutral_rules_fixture(&[Language::Python]);
    let checkout = tempfile::tempdir().unwrap();
    let root = checkout.path();
    let repo = git2::Repository::init(root).unwrap();
    let rel = Path::new("source.txt");
    let file = ProjectFile::new(root, rel);
    std::fs::write(file.abs_path(), "staged").unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(rel).unwrap();
    index.write().unwrap();

    let analyzer = TreeSitterAnalyzer::new(Arc::new(FileSetProject::new(root, [])), TestAdapter);
    assert!(analyzer.store_context.liveness.is_some());
    let staged = analyzer.git_index_oid_for_file(&file).unwrap();
    let outside = tempfile::NamedTempFile::new().unwrap();
    std::fs::remove_file(file.abs_path()).unwrap();
    assert_eq!(
        analyzer.resolve_live_source_for_file(&file).unwrap().oid,
        staged
    );
    std::os::unix::fs::symlink(outside.path(), file.abs_path()).unwrap();
    assert!(analyzer.resolve_live_source_for_file(&file).is_none());

    std::fs::remove_file(file.abs_path()).unwrap();
    crate::test_support::create_fifo(&file.abs_path());
    assert!(analyzer.resolve_live_source_for_file(&file).is_none());
}

#[test]
fn workspace_declaration_merge_is_order_independent_and_unique() {
    let alpha = unit("src/alpha.rs", "Alpha");
    let beta = unit("src/beta.rs", "Beta");
    let shadowed = unit("src/dirty.rs", "Old");
    let replacement = unit("src/dirty.rs", "New");
    let mut authoritative: HashSet<ProjectFile> = crate::hash::set_with_capacity(1);
    authoritative.insert(file("src/dirty.rs"));

    let merge = |persisted: Vec<CodeUnit>, overlay: Vec<CodeUnit>| {
        super::TreeSitterAnalyzerCore::merge_workspace_declaration_rows(
            persisted.into_iter().map(|unit| (unit, ())).collect(),
            &authoritative,
            overlay.into_iter().map(|unit| (unit, ())),
        )
        .into_iter()
        .map(|(unit, ())| unit)
        .collect::<Vec<_>>()
    };

    let expected = vec![alpha.clone(), beta.clone(), replacement.clone()];
    assert_eq!(
        merge(
            vec![beta.clone(), shadowed, alpha.clone()],
            vec![replacement.clone()]
        ),
        expected
    );
    assert_eq!(
        merge(
            vec![alpha.clone(), beta.clone()],
            vec![replacement.clone(), beta.clone()]
        ),
        expected
    );
    assert_eq!(
        merge(vec![beta.clone(), alpha.clone()], vec![beta, replacement]),
        expected
    );
}
