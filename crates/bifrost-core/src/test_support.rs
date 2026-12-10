use crate::analyzer::ProjectFile;
use crate::analyzer::source_facts::{SourceFactRows, SourceOccurrenceId};
use std::path::Path;
use tree_sitter::Node;

pub fn sqlite_error(code: i32) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None)
}

#[doc(hidden)]
pub fn wait_for_nonzero_count(mut waiting_count: impl FnMut() -> usize, message: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while waiting_count() == 0 {
        assert!(std::time::Instant::now() < deadline, "{message}");
        std::thread::yield_now();
    }
}

/// Wait until `released` reports that an evicted cache allocation is gone.
///
/// Moka removes an entry logically during maintenance, but its concurrent map
/// defers destroying the removed key and value as crossbeam-epoch garbage in
/// the removing thread's local bag. That bag reaches the global queue only
/// when it fills or is flushed, and the global epoch advances only once every
/// thread pinned anywhere in the process has observed it. A short wall-clock
/// wait therefore fails under parallel test load without any leak.
///
/// `released` should run the cache's pending maintenance before checking, so
/// logical evictions are applied on this thread. Each probe then flushes this
/// thread's deferred garbage and retries advancing the epoch. The generous
/// deadline only bounds a genuine leak; it is not part of the expected wait.
#[doc(hidden)]
pub fn wait_for_epoch_reclamation(mut released: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if released() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        crossbeam_epoch::pin().flush();
        std::thread::yield_now();
    }
}

/// Recursively visit every node in source-order preorder for shallow test fixtures.
pub fn walk_tree_preorder_reference<'tree>(root: Node<'tree>, mut visit: impl FnMut(Node<'tree>)) {
    fn visit_subtree<'tree>(node: Node<'tree>, visit: &mut impl FnMut(Node<'tree>)) {
        visit(node);
        for index in 0..node.child_count() {
            if let Some(child) = node.child(index) {
                visit_subtree(child, visit);
            }
        }
    }

    visit_subtree(root, &mut visit);
}

pub fn occurrence_text<'source>(
    source: &'source str,
    rows: &SourceFactRows,
    occurrence: SourceOccurrenceId,
) -> &'source str {
    let range = rows.occurrence(occurrence).range;
    &source[range.start_byte..range.end_byte]
}

pub fn assert_deep_clone_preparation(
    normalized_tokens: &[String],
    ast_signature: &str,
    depth: usize,
) {
    for delimiter in ["(", ")"] {
        let token = format!("OP:{delimiter}");
        let signature = format!("N:{delimiter}");
        assert_eq!(
            normalized_tokens
                .iter()
                .filter(|value| value.as_str() == token)
                .count(),
            depth
        );
        assert_eq!(ast_signature.matches(&signature).count(), depth);
    }
}

/// A project root that is absolute on the host OS (`/name` on Unix, `C:\name` on Windows).
///
/// `ProjectFile::new` asserts its root is absolute, and a Unix-only literal such as
/// `/workspace` is not absolute on Windows. Tests that need a root that does not exist on
/// disk use this instead of spelling a literal.
pub fn absolute_test_root(name: &str) -> std::path::PathBuf {
    if cfg!(windows) {
        std::path::PathBuf::from(format!(r"C:\{name}"))
    } else {
        std::path::PathBuf::from(format!("/{name}"))
    }
}

pub fn write_file(root: &Path, rel_path: &str, contents: &str) -> ProjectFile {
    let file = ProjectFile::new(root.to_path_buf(), rel_path);
    file.write(contents).expect("write fixture file");
    file
}
