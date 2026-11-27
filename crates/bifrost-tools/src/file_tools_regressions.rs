use super::*;
use brokk_bifrost_analysis::test_support::AnalyzerFixture as Fixture;

fn search(
    analyzer: &dyn IAnalyzer,
    patterns: &[&str],
    context_lines: usize,
    insensitive: bool,
) -> SearchFileContentsResult {
    search_file_contents(
        analyzer,
        SearchFileContentsParams {
            patterns: patterns.iter().map(|p| (*p).to_string()).collect(),
            file_path: None,
            context_lines,
            case_insensitive: insensitive,
        },
    )
}

#[test]
fn content_sampling_reports_omitted_lines_and_exact_boundaries() {
    let fifty = (1..=50)
        .map(|n| format!("line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let sixty = (1..=60)
        .map(|n| format!("line {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let fix = Fixture::new(&[("exact.txt", &fifty), ("long.txt", &sixty)]);
    let result = get_file_contents(
        fix.analyzer.analyzer(),
        GetFileContentsParams {
            file_paths: vec!["exact.txt".into(), "long.txt".into()],
        },
    );
    assert_eq!(result.files.len(), 2);
    assert_eq!(result.files[0].content, fifty);
    assert!(!result.files[0].truncated);
    assert_eq!(result.files[0].total_lines, Some(50));
    assert!(result.files[1].truncated);
    assert_eq!(result.files[1].total_lines, Some(60));
    assert_eq!(result.files[1].head_lines, Some(25));
    assert_eq!(result.files[1].tail_lines, Some(25));
    assert!(result.files[1].content.contains("OMITTED 10 LINES"));
}

#[test]
fn content_line_byte_budget_admits_exact_size_and_cuts_after_last_allowed_byte() {
    let exact = "a".repeat(2048);
    let long = format!("{}Xy", "a".repeat(2047));
    let fix = Fixture::new(&[("exact.txt", &exact), ("long.txt", &long)]);
    let result = get_file_contents(
        fix.analyzer.analyzer(),
        GetFileContentsParams {
            file_paths: vec!["exact.txt".into(), "long.txt".into()],
        },
    );
    assert_eq!(result.files[0].content, exact);
    assert_eq!(
        result.files[1].content,
        format!("{}X [TRUNCATED at 2048 chars]", "a".repeat(2047))
    );
}

#[test]
fn alternatives_whitespace_and_case_apply_to_file_and_line_search() {
    let fix = Fixture::new(&[
        ("a.txt", "alpha\n"),
        ("b.txt", "beta\n"),
        ("c.txt", "Alpha\n"),
    ]);
    let found = find_files_containing(
        fix.analyzer.analyzer(),
        FindFilesContainingParams {
            patterns: vec![" alpha ".into(), "beta".into()],
            limit: 2,
            case_insensitive: false,
        },
    );
    assert_eq!(found.files, vec!["a.txt", "b.txt"]);
    assert!(!found.truncated);
    let found = find_files_containing(
        fix.analyzer.analyzer(),
        FindFilesContainingParams {
            patterns: vec!["alpha".into()],
            limit: 1,
            case_insensitive: true,
        },
    );
    assert_eq!(found.files.len(), 1);
    assert!(found.truncated);
    let result = search(fix.analyzer.analyzer(), &[" alpha ", "beta"], 0, false);
    assert_eq!(
        result
            .matches
            .iter()
            .map(|g| g.path.as_str())
            .collect::<Vec<_>>(),
        vec!["a.txt", "b.txt"]
    );
    let result = search(fix.analyzer.analyzer(), &["alpha"], 0, true);
    assert_eq!(result.matches.len(), 2);
}

#[test]
fn context_limit_preserves_twenty_preceding_lines() {
    let text = (1..=20)
        .map(|n| format!("line {n}"))
        .chain(std::iter::once("NEEDLE".into()))
        .collect::<Vec<_>>()
        .join("\n");
    let fix = Fixture::new(&[("a.txt", &text)]);
    let result = search(fix.analyzer.analyzer(), &["NEEDLE"], 20, false);
    assert_eq!(result.matches[0].matches[0].before.len(), 20);
    assert_eq!(result.matches[0].matches[0].before[0], "line 1");
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "33d7a18877a4: exactly fifty file hits followed by a nonmatching line falsely reported truncation"
)]
fn search_reports_truncation_only_for_an_omitted_hit() {
    let fifty = "NEEDLE\n".repeat(50);
    let fix = Fixture::new(&[
        ("exact.txt", &format!("{fifty}OTHER\n")),
        ("over.txt", &format!("{fifty}NEEDLE\n")),
    ]);
    let result = search(fix.analyzer.analyzer(), &["NEEDLE"], 0, false);
    let exact = result
        .matches
        .iter()
        .find(|g| g.path == "exact.txt")
        .unwrap();
    let over = result
        .matches
        .iter()
        .find(|g| g.path == "over.txt")
        .unwrap();
    assert_eq!(exact.matches.len(), 50);
    assert!(!exact.truncated);
    assert!(over.truncated);
    assert!(result.truncated);
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "a6bff4d37851: an over-limit file was silently omitted from a complete search answer"
)]
fn search_reports_skipped_over_limit_file() {
    let text = format!("{}x", "x\n".repeat(MAX_LINES_PER_FILE_SCAN));
    let exact = "x\n".repeat(MAX_LINES_PER_FILE_SCAN);
    let fix = Fixture::new(&[("exact.txt", &exact), ("large.txt", &text)]);
    let result = search(fix.analyzer.analyzer(), &["x"], 0, false);
    assert!(result.truncated);
    assert!(result.matches.iter().any(|group| group.path == "exact.txt"));
    assert!(
        result
            .incomplete_reasons
            .iter()
            .any(|r| r == "line_limit: large.txt")
    );
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "33d7a18877a4: workspace enumeration errors looked like complete empty search answers"
)]
fn file_search_reports_workspace_listing_error() {
    use std::os::unix::fs::PermissionsExt;
    let fix = Fixture::new(&[("a.txt", "NEEDLE")]);
    let root = fix.analyzer.analyzer().project().root().to_path_buf();
    let denied = root.join("denied");
    std::fs::create_dir(&denied).unwrap();
    let blocked = denied.join("blocked.txt");
    std::fs::write(&blocked, "NEEDLE").unwrap();
    std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root can still read through mode 0o000, so it cannot exercise this error.
    if std::fs::read(&blocked).is_ok() {
        std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    fix.analyzer
        .analyzer()
        .project()
        .invalidate_cached_file_listing();
    let contents = search(fix.analyzer.analyzer(), &["NEEDLE"], 0, false);
    let files = find_files_containing(
        fix.analyzer.analyzer(),
        FindFilesContainingParams {
            patterns: vec!["NEEDLE".into()],
            limit: 1,
            case_insensitive: false,
        },
    );
    std::fs::set_permissions(&denied, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(contents.matches.iter().any(|group| group.path == "a.txt"));
    assert!(
        contents
            .incomplete_reasons
            .iter()
            .any(|r| r.starts_with("all_files:"))
    );
    assert!(!files.incomplete_reasons.is_empty());
}

#[test]
fn three_megabyte_text_file_remains_searchable() {
    let text = format!("{}\nUNIQUE_SENTINEL", "x".repeat(3 * 1024 * 1024));
    let fix = Fixture::new(&[("large.txt", &text)]);
    let result = search(fix.analyzer.analyzer(), &["UNIQUE_SENTINEL"], 0, false);
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].matches[0].text, "UNIQUE_SENTINEL");
    let found = find_files_containing(
        fix.analyzer.analyzer(),
        FindFilesContainingParams {
            patterns: vec!["UNIQUE_SENTINEL".into()],
            limit: 1,
            case_insensitive: false,
        },
    );
    assert_eq!(found.files, vec!["large.txt"]);
}

/// A Git workspace whose committed symlinks point outside it: a file link, a
/// directory link, a link named like a `rev:path` literal and a link with a
/// source extension, beside in-workspace file links (relative and absolute)
/// that must keep working.
#[cfg(unix)]
struct EscapingLinks {
    _outside: tempfile::TempDir,
    _root: tempfile::TempDir,
    analyzer: brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
}

#[cfg(unix)]
impl EscapingLinks {
    const SECRET: &'static str = "SECRET-CONTENT-42";

    fn new() -> Self {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("id_rsa"), format!("{}\n", Self::SECRET)).unwrap();
        std::fs::write(
            outside.path().join("leak.py"),
            format!("leaked = \"{}\"\n", Self::SECRET),
        )
        .unwrap();
        let root = tempfile::tempdir().unwrap();
        // The project keeps the canonical root, and an absolute link must spell
        // that root (macOS temporary directories sit under a `/var` link).
        let canonical = root.path().canonicalize().unwrap();
        let path = canonical.as_path();
        std::fs::write(path.join("main.py"), "def main():\n    return 1\n").unwrap();
        std::fs::write(path.join("target.py"), "inside = \"INSIDE-TEXT\"\n").unwrap();
        symlink("target.py", path.join("inlink.py")).unwrap();
        symlink(path.join("target.py"), path.join("abslink.py")).unwrap();
        // Shares a basename with the refused root `notes.txt` link.
        std::fs::create_dir(path.join("sub")).unwrap();
        std::fs::write(path.join("sub/notes.txt"), "unrelated\n").unwrap();
        symlink(outside.path().join("id_rsa"), path.join("notes.txt")).unwrap();
        symlink(outside.path(), path.join("dirlink")).unwrap();
        symlink(outside.path().join("id_rsa"), path.join("a:b")).unwrap();
        symlink(outside.path().join("leak.py"), path.join("linked.py")).unwrap();
        let repo = git2::Repository::init(path).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let author = git2::Signature::now("t", "t@example.invalid").unwrap();
        repo.commit(Some("HEAD"), &author, &author, "init", &tree, &[])
            .unwrap();
        let project: std::sync::Arc<dyn Project> = std::sync::Arc::new(
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(path.to_path_buf())
                .unwrap(),
        );
        let analyzer = brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer::build_ephemeral_footgun(
            project,
            brokk_bifrost_analysis::test_support::no_host_jdk_config(),
        )
        .unwrap();
        Self {
            _outside: outside,
            _root: root,
            analyzer,
        }
    }
}

#[cfg(unix)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#14723: get_file_contents and search_file_contents returned files read through repository symlinks that leave the workspace"
)]
fn file_tools_never_read_through_a_symlink_that_leaves_the_workspace() {
    let fix = EscapingLinks::new();
    let analyzer = fix.analyzer.analyzer();

    let escaping = ["notes.txt", "dirlink/id_rsa", "dirlink/leak.py", "a:b"];
    let result = get_file_contents(
        analyzer,
        GetFileContentsParams {
            file_paths: escaping
                .iter()
                .chain(&["main.py", "inlink.py", "abslink.py"])
                .map(|path| (*path).to_string())
                .collect(),
        },
    );
    let returned: Vec<(&str, &str)> = result
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.content.as_str()))
        .collect();
    assert_eq!(
        returned,
        [
            ("main.py", "def main():\n    return 1\n"),
            ("inlink.py", "inside = \"INSIDE-TEXT\"\n"),
            ("abslink.py", "inside = \"INSIDE-TEXT\"\n"),
        ],
        "only in-workspace content is returned: {result:?}"
    );
    for path in escaping {
        assert!(
            result
                .not_found
                .iter()
                .any(|entry| entry.starts_with(&format!("{path}: ")) && entry.contains("refused")),
            "{path} is reported as a refused read: {:?}",
            result.not_found
        );
    }

    for file_path in [
        None,
        Some("notes.txt"),
        Some("a:b"),
        Some("dirlink/id_rsa"),
        Some("dirlink"),
    ] {
        let found = search_file_contents(
            analyzer,
            SearchFileContentsParams {
                patterns: vec!["SECRET".into()],
                file_path: file_path.map(str::to_string),
                context_lines: 0,
                case_insensitive: false,
            },
        );
        assert!(found.matches.is_empty(), "{file_path:?}: {found:?}");
        // Selectors reject a colon-named path before any filesystem probe,
        // as they do for a regular file of that name, so it is unmatched.
        if file_path == Some("a:b") {
            assert_eq!(found.unmatched_paths, ["a:b"]);
        } else if let Some(path) = file_path {
            assert!(
                found
                    .unmatched_paths
                    .iter()
                    .any(|entry| entry.starts_with(&format!("{path}: "))
                        && entry.contains("refused")),
                "{path} is reported as refused: {found:?}"
            );
        }
    }
    let containing = find_files_containing(
        analyzer,
        FindFilesContainingParams {
            patterns: vec!["SECRET".into(), "INSIDE-TEXT".into()],
            limit: 10,
            case_insensitive: false,
        },
    );
    assert_eq!(containing.files, ["abslink.py", "inlink.py", "target.py"]);

    // The Git listing records the escaping links as omissions instead of
    // listing them as files, so nothing indexes their targets.
    let listed: Vec<String> = analyzer
        .project()
        .all_files()
        .unwrap()
        .iter()
        .map(rel_path_string)
        .collect();
    assert_eq!(
        listed,
        [
            "abslink.py",
            "inlink.py",
            "main.py",
            "sub/notes.txt",
            "target.py"
        ]
    );
}
