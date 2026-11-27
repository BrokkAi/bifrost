//! Probe for #14705 option (B): what Manual-strategy `update_paths` answers
//! when the caller's changed-path list omits an edited file or a deletion.
//!
//! The hosted runner checks out a new commit and passes the commit diff to
//! `update_paths`. Option (B) is fail-closed only if an incomplete list is
//! discovered or refused. These tests record what the engine does today:
//! each asserts the true tree, so a stale answer fails with the observed
//! symbols in the message.
//!
//! Every probe names each symbol change commit 2 makes, one per changed file
//! (`Change`). A successful update must publish all of them; a refusal must
//! carry the recognized code and publish none of them. Either way, every
//! marker in a file commit 2 left unchanged must stay visible. Absence counts only in
//! a complete (untruncated) search answer. Each probe first runs its own
//! control: the same transition with the complete list must succeed.
//! `empty_list_without_a_change_succeeds` is the empty list's control: a
//! no-op advance to an identical tree must succeed.
//!
//! The deletion cases check only `search_symbols`. A passing deletion probe is
//! NOT evidence that an omitted deletion fails closed: indexed membership and
//! scoped `run_policy` answers are not checked here. That check belongs to the
//! update_to_revision change, compared with a cold build.
//!
//! The probes are `#[ignore]`d so the default suite stays green while the
//! engine still answers stale. Rerun them against a candidate engine with:
//! `mbx nextest run -p brokk-bifrost-mcp --test bifrost_mcp_server --run-ignored ignored-only --no-fail-fast -E 'test(manual_update_incomplete_diff::)'`
//! At origin/master 400c177b3f every control passes; the empty-list and both
//! omitted-edit cases fail (stale); both omitted-deletion cases pass, on
//! `search_symbols` only.

use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
    SEMANTIC_PACK_CACHE_ROOT_ENV, default_semantic_pack_catalog_root,
    default_semantic_pack_catalog_root_with_override,
};
use brokk_bifrost_mcp::searchtools_service::{
    SearchToolsService, SearchToolsServiceError, SearchToolsServiceErrorCode,
};
use serde_json::{Value, json};
use std::path::Path;

/// The typed code and reasons that mark the intended refusal of an incomplete
/// changed list. `update_paths` still documents its legacy trust-the-list
/// behavior; `update_to_revision` carries these typed workspace refusals.
const EXPECTED_REFUSAL_CODE: Option<SearchToolsServiceErrorCode> =
    Some(SearchToolsServiceErrorCode::WorkspaceUnavailable);
const EXPECTED_REFUSAL_REASONS: &[&str] = &[
    "worktree_dirty",
    "head_mismatch",
    "recorded_revision_unknown",
    "revision_not_found",
    "configuration_changed",
    "submodule_present",
    "selective_checkout",
    "status_unknown",
    "dirty_set_too_large",
    "update_not_certified",
    "worktree_changed",
    "git_error",
];

/// One symbol change in commit 2: `pattern` finds it, `old` is its commit-1
/// symbol, and `new` its commit-2 symbol (`None` when the file is deleted).
#[derive(Clone, Copy)]
struct Change {
    pattern: &'static str,
    old: &'static str,
    new: Option<&'static str>,
}

const EDITED: Change = Change {
    pattern: "probe_alpha_.*",
    old: "probe_alpha_before",
    new: Some("probe_alpha_after"),
};
const EDITED_SAME_SIZE: Change = Change {
    pattern: "probe_alpha_.*",
    old: "probe_alpha_before",
    new: Some("probe_alpha_beyond"),
};
const LISTED: Change = Change {
    pattern: "probe_listed_.*",
    old: "probe_listed_before",
    new: Some("probe_listed_after"),
};
const LIB: Change = Change {
    pattern: "probe_lib_.*",
    old: "probe_lib_before",
    new: Some("probe_lib_after"),
};
const GONE: Change = Change {
    pattern: "probe_gone_.*",
    old: "probe_gone_fn",
    new: None,
};

/// Commit `paths` by name through the shared fixture helper: a path that
/// still exists is staged, a missing one is removed. Staging by name never
/// relies on libgit2's index-to-worktree diff, which can skip a same-size,
/// same-mtime rewrite.
fn commit_paths(repo: &git2::Repository, root: &Path, paths: &[&str], message: &str) {
    let (add, remove): (Vec<&str>, Vec<&str>) = paths
        .iter()
        .copied()
        .partition(|path| root.join(path).exists());
    let signature = git2::Signature::now("probe", "probe@example.invalid").expect("signature");
    super::test_git::commit_paths_with_removals(repo, &add, &remove, message, &signature);
}

/// A complete search answer. Absence of a symbol is evidence only when the
/// answer is complete: `truncated` also reports incomplete reads.
fn symbol_names(service: &SearchToolsService, pattern: &str) -> Value {
    let result = service
        .call_tool_value(
            "search_symbols",
            json!({"patterns": [pattern], "include_tests": true, "limit": 100}),
        )
        .expect("search_symbols");
    assert_eq!(
        result["truncated"], false,
        "search must be complete: {result}"
    );
    result
}

fn mentions(result: &Value, name: &str) -> bool {
    result.to_string().contains(name)
}

/// Every change is published: the commit-2 symbol present (if any) and the
/// commit-1 symbol gone.
fn assert_all_published(service: &SearchToolsService, changes: &[Change], context: &str) {
    for change in changes {
        let found = symbol_names(service, change.pattern);
        assert!(
            change.new.is_none_or(|new| mentions(&found, new)) && !mentions(&found, change.old),
            "{context}: {} not published in full: {found}",
            change.pattern
        );
    }
}

/// A refusal is fail-closed only if it carries the recognized code and
/// published nothing: every change still shows its commit-1 symbol and not
/// its commit-2 one. A search that fails afterwards cannot show that, so it
/// fails the probe.
fn assert_refusal_published_nothing(
    service: &SearchToolsService,
    error: &SearchToolsServiceError,
    changes: &[Change],
) {
    assert!(
        EXPECTED_REFUSAL_CODE.is_some_and(|code| error.code == code)
            && error
                .workspace_incomplete_reason()
                .is_some_and(|reason| EXPECTED_REFUSAL_REASONS.contains(&reason)),
        "update_paths failed without the recognized incomplete-diff refusal \
         (expected code {EXPECTED_REFUSAL_CODE:?} and reason in {EXPECTED_REFUSAL_REASONS:?}): {error:?}"
    );
    for change in changes {
        let found = service
            .call_tool_value(
                "search_symbols",
                json!({"patterns": [change.pattern], "include_tests": true, "limit": 100}),
            )
            .unwrap_or_else(|search| {
                panic!(
                    "cannot verify that the refused update published nothing: \
                     update error={error:?} search error={search:?}"
                )
            });
        assert!(
            found["truncated"] == false
                && mentions(&found, change.old)
                && change.new.is_none_or(|new| !mentions(&found, new)),
            "refused update published part of commit 2: error={error:?} symbols={found}"
        );
    }
}

/// Every commit-1 marker in a file that commit 2 did not change is still
/// visible: an update, or a refusal, must not drop unchanged symbols.
fn assert_unchanged_kept(service: &SearchToolsService, changes: &[Change], context: &str) {
    for marker in [EDITED, LISTED, LIB, GONE] {
        if changes
            .iter()
            .any(|change| change.pattern == marker.pattern)
        {
            continue;
        }
        let found = symbol_names(service, marker.pattern);
        assert!(
            mentions(&found, marker.old),
            "{context}: unchanged {} was dropped: {found}",
            marker.old
        );
    }
}

/// Apply `paths` and check the verdict over every change commit 2 made.
fn update_and_judge(
    service: &SearchToolsService,
    paths: &[&str],
    changes: &[Change],
    context: &str,
) {
    match service.call_tool_value("update_paths", json!({ "paths": paths })) {
        Err(error) => assert_refusal_published_nothing(service, &error, changes),
        Ok(_) => assert_all_published(service, changes, context),
    }
    assert_unchanged_kept(service, changes, context);
}

const COMMIT_1_PATHS: [&str; 5] = [
    "Cargo.toml",
    "src/lib.rs",
    "src/edited.rs",
    "src/gone.rs",
    "src/listed.rs",
];

/// A workspace at commit 1, indexed by a Manual persisted service. Each file
/// defines one marker function, so every file's change is observable.
struct WorkspaceGuards {
    _ignore_home: crate::common::ignore_home::IsolatedIgnoreHome,
    _temp: tempfile::TempDir,
}

fn workspace() -> (
    WorkspaceGuards,
    std::path::PathBuf,
    git2::Repository,
    SearchToolsService,
) {
    let ignore_home = crate::common::ignore_home::IsolatedIgnoreHome::new();
    let temp = tempfile::tempdir().expect("workspace");
    let root = temp.path().canonicalize().expect("absolute root");
    let repo = git2::Repository::init(&root).expect("git init");
    std::fs::create_dir_all(root.join("src")).expect("src");
    write(
        &root,
        "Cargo.toml",
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &root,
        "src/lib.rs",
        "pub mod edited;\npub mod gone;\npub mod listed;\npub fn probe_lib_before() {}\n",
    );
    write(&root, "src/edited.rs", "pub fn probe_alpha_before() {}\n");
    write(&root, "src/gone.rs", "pub fn probe_gone_fn() {}\n");
    write(&root, "src/listed.rs", "pub fn probe_listed_before() {}\n");
    commit_paths(&repo, &root, &COMMIT_1_PATHS, "commit 1");
    // The persisted service must open a store this fixture owns, never an
    // ambient BIFROST_CACHE_DIR or a checkout's shared cache (issue #1588).
    crate::common::scratch_cache::assert_cache_is_scratch(&root);
    // The Manual service also opens the default semantic-pack catalog
    // read-write. Without BIFROST_SEMANTIC_PACK_CACHE_ROOT it sits in the
    // cache directory checked above; that override would point both fixtures
    // at one shared, possibly live, host catalog.
    let catalog = default_semantic_pack_catalog_root(&root);
    assert_eq!(
        catalog,
        default_semantic_pack_catalog_root_with_override(&root, None),
        "the probe must own its semantic-pack catalog: {catalog:?} comes from an \
         ambient {SEMANTIC_PACK_CACHE_ROOT_ENV}; unset it for this run"
    );
    let service = SearchToolsService::new_manual_persisted(root.clone()).expect("service");
    for change in [EDITED, LISTED, LIB, GONE] {
        assert!(
            mentions(&symbol_names(&service, change.pattern), change.old),
            "commit 1 indexed {}",
            change.old
        );
    }
    (
        WorkspaceGuards {
            _ignore_home: ignore_home,
            _temp: temp,
        },
        root,
        repo,
        service,
    )
}

fn write(root: &Path, relative: &str, text: &str) {
    std::fs::write(root.join(relative), text).expect("write");
}

/// Commit 2 transitions. Each writes the commit-2 working tree on top of
/// commit 1.
fn edit_and_listed(root: &Path) {
    write(root, "src/edited.rs", "pub fn probe_alpha_after() {}\n");
    write(root, "src/listed.rs", "pub fn probe_listed_after() {}\n");
}

/// The edit keeps both the size and the modification time of the original,
/// as some editors and revision checkouts do, so a size-and-mtime stat check
/// cannot see it.
fn same_size_same_mtime_edit_and_listed(root: &Path) {
    let edited = root.join("src/edited.rs");
    let mtime = std::fs::metadata(&edited)
        .and_then(|metadata| metadata.modified())
        .expect("commit-1 mtime");
    write(root, "src/edited.rs", "pub fn probe_alpha_beyond() {}\n");
    std::fs::File::options()
        .write(true)
        .open(&edited)
        .and_then(|file| file.set_modified(mtime))
        .expect("restore mtime");
    write(root, "src/listed.rs", "pub fn probe_listed_after() {}\n");
}

/// `src/gone.rs` removed and its `mod` line dropped from `src/lib.rs`, whose
/// marker changes too.
fn deletion_and_listed(root: &Path) {
    std::fs::remove_file(root.join("src/gone.rs")).expect("delete");
    write(
        root,
        "src/lib.rs",
        "pub mod edited;\npub mod listed;\npub fn probe_lib_after() {}\n",
    );
    write(root, "src/listed.rs", "pub fn probe_listed_after() {}\n");
}

fn deletion_alone_and_listed(root: &Path) {
    std::fs::remove_file(root.join("src/gone.rs")).expect("delete");
    write(root, "src/listed.rs", "pub fn probe_listed_after() {}\n");
}

fn edit_only(root: &Path) {
    write(root, "src/edited.rs", "pub fn probe_alpha_after() {}\n");
}

/// Run one probe. First the control: on a fresh workspace, the same
/// transition with the `complete` list must succeed and publish every change,
/// so a candidate that refuses this kind of update outright cannot pass.
/// Then the probe itself: the same transition with the incomplete `listed`
/// list, judged by `update_and_judge`.
fn probe(
    transition: fn(&Path),
    listed: &[&str],
    complete: &[&str],
    changes: &[Change],
    context: &str,
) {
    {
        let (_temp, root, repo, service) = workspace();
        transition(&root);
        commit_paths(&repo, &root, complete, "commit 2");
        service
            .call_tool_value("update_paths", json!({ "paths": complete }))
            .unwrap_or_else(|error| {
                panic!("{context} control: the complete list was refused: {error:?}")
            });
        assert_all_published(&service, changes, &format!("{context} control"));
        assert_unchanged_kept(&service, changes, &format!("{context} control"));
    }
    let (_temp, root, repo, service) = workspace();
    transition(&root);
    commit_paths(&repo, &root, complete, "commit 2");
    update_and_judge(&service, listed, changes, context);
}

#[test]
#[ignore = "probe: omitted paths are answered stale on master; run with --run-ignored"]
fn omitted_edit_is_discovered_or_refused() {
    probe(
        edit_and_listed,
        &["src/listed.rs"],
        &["src/listed.rs", "src/edited.rs"],
        &[LISTED, EDITED],
        "omitted edit",
    );
}

#[test]
#[ignore = "probe: omitted paths are answered stale on master; run with --run-ignored"]
fn omitted_same_size_same_mtime_edit_is_discovered_or_refused() {
    probe(
        same_size_same_mtime_edit_and_listed,
        &["src/listed.rs"],
        &["src/listed.rs", "src/edited.rs"],
        &[LISTED, EDITED_SAME_SIZE],
        "omitted same-size same-mtime edit",
    );
}

#[test]
#[ignore = "probe: omitted paths are answered stale on master; run with --run-ignored"]
fn omitted_deletion_is_discovered_or_refused() {
    probe(
        deletion_and_listed,
        &["src/listed.rs", "src/lib.rs"],
        &["src/listed.rs", "src/lib.rs", "src/gone.rs"],
        &[LISTED, LIB, GONE],
        "omitted deletion",
    );
}

/// The deletion is the only omitted change and no listed file mentions it, so
/// nothing but the engine's own reconciliation could discover it.
#[test]
#[ignore = "probe: omitted paths are answered stale on master; run with --run-ignored"]
fn omitted_deletion_alone_is_discovered_or_refused() {
    probe(
        deletion_alone_and_listed,
        &["src/listed.rs"],
        &["src/listed.rs", "src/gone.rs"],
        &[LISTED, GONE],
        "omitted deletion alone",
    );
}

/// An update that names no path although the checkout changed. An empty list
/// can succeed before any reconciliation runs, so it is covered on its own.
#[test]
#[ignore = "probe: omitted paths are answered stale on master; run with --run-ignored"]
fn empty_list_after_a_change_is_discovered_or_refused() {
    probe(edit_only, &[], &["src/edited.rs"], &[EDITED], "empty list");
}

/// Control for the empty-list probe: advancing to a commit with an identical
/// tree and passing `paths: []` is a valid no-op. It must succeed and leave
/// every commit-1 symbol in place, so a candidate that refuses every empty
/// list cannot pass the gate.
#[test]
#[ignore = "probe: run with the other incomplete-diff probes via --run-ignored"]
fn empty_list_without_a_change_succeeds() {
    let (_temp, _root, repo, service) = workspace();
    let head = repo
        .head()
        .and_then(|head| head.peel_to_commit())
        .expect("commit 1");
    let signature = git2::Signature::now("probe", "probe@example.invalid").expect("signature");
    repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "commit 2, identical tree",
        &head.tree().expect("tree"),
        &[&head],
    )
    .expect("commit");
    service
        .call_tool_value("update_paths", json!({"paths": []}))
        .unwrap_or_else(|error| {
            panic!("an empty list for an unchanged tree was refused: {error:?}")
        });
    for change in [EDITED, LISTED, LIB, GONE] {
        let found = symbol_names(&service, change.pattern);
        assert!(
            mentions(&found, change.old) && change.new.is_none_or(|new| !mentions(&found, new)),
            "an empty no-op update changed {}: {found}",
            change.pattern
        );
    }
}
