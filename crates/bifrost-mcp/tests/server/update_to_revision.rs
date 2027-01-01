//! Integration tests for `update_to_revision` plain mode (#15006 Milestone 2).
//!
//! Covers:
//! - T9 plain-mode transitions compared against a cold build of the same commit
//!   (edit, same-size restored-mtime edit, deletion + `mod` removal, deletion
//!   alone, identical-tree commit with `changed_paths == 0`);
//! - Provenance survival across pack settling (`activate` -> query ->
//!   `update_to_revision` -> query -> `update_to_revision`);
//! - All plain-mode refusal reasons with `retryable` flags and preserved prior
//!   snapshots;
//! - Git-ignored `.bifrostignore` and `.cargo/config.toml` revalidation;
//! - 6-field wire result + advertised `outputSchema` + JSON-RPC error envelope.

use brokk_bifrost_analysis::analyzer::semantic_model::catalog::{
    SEMANTIC_PACK_CACHE_ROOT_ENV, default_semantic_pack_catalog_root,
    default_semantic_pack_catalog_root_with_override,
};
use brokk_bifrost_mcp::searchtools_service::{
    SearchToolsService, SearchToolsServiceError, SearchToolsServiceErrorCode,
};
use brokk_bifrost_test_macros::hardwon;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use crate::{
    DrainedStderr, assert_structured_content_matches_advertised_schema, call_tool,
    initialize_session, round_trip,
};
use std::io::BufReader;

const COMMIT_1_PATHS: [&str; 6] = [
    "Cargo.toml",
    "policies/gone-fn.rqlp",
    "src/lib.rs",
    "src/edited.rs",
    "src/gone.rs",
    "src/listed.rs",
];

const GONE_POLICY: &str = "\
(policy
  (id \"utr/gone-fn\")
  (title \"Flags probe_gone_fn\")
  (severity warning)
  (match (function (name/regex \"^probe_gone_fn$\")))
  (message \"found probe_gone_fn\"))
";

fn write(root: &Path, relative: &str, text: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(path, text).expect("write");
}

/// Create the default workspace-local store before aging the fixture.
///
/// The first persisted build opens `.bifrost/cache` after it has listed the
/// workspace. Creating `.bifrost` after the quiet window moves the root
/// directory's timestamp into the racy ignore-input window, so the initial
/// build records no revision. `recorded_revision_tests` pre-creates the store
/// for the same reason (#15183).
fn precreate_default_store(root: &Path) {
    std::fs::create_dir_all(
        root.join(brokk_bifrost_core::gitblob::PROJECT_DIR_NAME)
            .join(brokk_bifrost_core::gitblob::CACHE_SUBDIR_NAME),
    )
    .expect("create default store directory");
}

fn commit_paths(repo: &git2::Repository, root: &Path, paths: &[&str], message: &str) -> git2::Oid {
    let (add, remove): (Vec<&str>, Vec<&str>) = paths
        .iter()
        .copied()
        .partition(|path| root.join(path).exists());
    let signature = git2::Signature::now("utr", "utr@example.invalid").expect("signature");
    super::test_git::commit_paths_with_removals(repo, &add, &remove, message, &signature)
}

fn head_oid(repo: &git2::Repository) -> git2::Oid {
    repo.head()
        .and_then(|head| head.peel_to_commit())
        .expect("HEAD commit")
        .id()
}

fn checkout_commit(repo: &git2::Repository, oid: git2::Oid) {
    let commit = repo.find_commit(oid).expect("find commit");
    let mut opts = git2::build::CheckoutBuilder::new();
    opts.force();
    repo.checkout_tree(commit.as_object(), Some(&mut opts))
        .expect("checkout tree");
    repo.set_head_detached(oid).expect("detach HEAD");
}

fn git_cmd(root: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .current_dir(root)
        .args(args)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?} failed: {status}");
}

struct WorkspaceGuards {
    // Drop order matters: restore process env before removing `_temp`.
    _ignore_home: crate::common::ignore_home::IsolatedIgnoreHome,
    _temp: tempfile::TempDir,
}

fn init_workspace() -> (
    WorkspaceGuards,
    PathBuf,
    git2::Repository,
    SearchToolsService,
) {
    init_workspace_with_extra_files(&[])
}

fn init_workspace_with_extra_files(
    extra: &[(&str, &str)],
) -> (
    WorkspaceGuards,
    PathBuf,
    git2::Repository,
    SearchToolsService,
) {
    let ignore_home = crate::common::ignore_home::IsolatedIgnoreHome::new();
    let temp = tempfile::tempdir().expect("workspace");
    let root = temp.path().canonicalize().expect("absolute root");
    let repo = git2::Repository::init(&root).expect("git init");
    write(
        &root,
        "Cargo.toml",
        "[package]\nname = \"utr_fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&root, "policies/gone-fn.rqlp", GONE_POLICY);
    write(
        &root,
        "src/lib.rs",
        "pub mod edited;\npub mod gone;\npub mod listed;\npub fn surviving_target() -> i32 { 1 }\npub fn probe_lib_before() {}\n",
    );
    write(&root, "src/edited.rs", "pub fn probe_alpha_before() {}\n");
    write(
        &root,
        "src/gone.rs",
        "pub fn probe_gone_fn() -> i32 { crate::surviving_target() }\n",
    );
    write(&root, "src/listed.rs", "pub fn probe_listed_before() {}\n");
    commit_paths(&repo, &root, &COMMIT_1_PATHS, "commit 1");
    for (relative, text) in extra {
        write(&root, relative, text);
    }
    precreate_default_store(&root);
    // Establish a quiet window past the 2s filesystem ctime granularity so the
    // initial build's ignore receipt certifies and records commit 1.
    std::thread::sleep(std::time::Duration::from_millis(2100));

    crate::common::scratch_cache::assert_cache_is_scratch(&root);
    let catalog = default_semantic_pack_catalog_root(&root);
    assert_eq!(
        catalog,
        default_semantic_pack_catalog_root_with_override(&root, None),
        "ambient {SEMANTIC_PACK_CACHE_ROOT_ENV} must not leak into fixture"
    );

    let service = SearchToolsService::new_manual_persisted(root.clone()).expect("service");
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

fn cold_service(root: &Path) -> SearchToolsService {
    SearchToolsService::new_manual_persisted(root.to_path_buf()).expect("cold service")
}

fn search_symbols(service: &SearchToolsService, pattern: &str) -> Value {
    let value = service
        .call_tool_value(
            "search_symbols",
            json!({"patterns": [pattern], "include_tests": true, "limit": 100}),
        )
        .expect("search_symbols");
    assert_eq!(value["truncated"], false, "truncated search: {value}");
    value
}

fn assert_refused(
    result: Result<Value, SearchToolsServiceError>,
    expected_reason: &str,
    expected_retryable: bool,
) {
    let error = result.expect_err("expected refusal");
    assert_eq!(
        error.code,
        SearchToolsServiceErrorCode::WorkspaceUnavailable,
        "unexpected error code: {error:?}"
    );
    assert_eq!(
        error.workspace_incomplete_reason(),
        Some(expected_reason),
        "unexpected refusal reason: {error:?}"
    );
    assert_eq!(
        error.workspace_incomplete_retryable(),
        Some(expected_retryable),
        "unexpected retryable flag: {error:?}"
    );
}

fn assert_six_field_success(
    result: &Value,
    expected_rev: git2::Oid,
    expected_prev: git2::Oid,
    expected_changed_paths: usize,
) {
    let obj = result.as_object().expect("JSON object");
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "changed_paths",
            "dirty_paths",
            "ok",
            "previous_revision",
            "revision",
            "worktree",
        ],
        "update_to_revision must return exact 6-field shape (no analyzed_files): {result}"
    );
    assert_eq!(result["ok"], true);
    assert_eq!(result["revision"], expected_rev.to_string());
    assert_eq!(result["previous_revision"], expected_prev.to_string());
    assert_eq!(result["worktree"], false);
    assert_eq!(result["dirty_paths"], 0);
    assert_eq!(result["changed_paths"], expected_changed_paths);
}

fn compare_deletion_surfaces_with_cold(warm: &SearchToolsService, cold: &SearchToolsService) {
    // 1. search_symbols across every marker
    for pattern in ["probe_.*", "surviving_target"] {
        assert_eq!(
            search_symbols(warm, pattern),
            search_symbols(cold, pattern),
            "search_symbols({pattern}) diverged from cold build"
        );
    }

    // 2. run_policy with a `sources` selector covering the deleted file:
    //    either matches cold build findings/membership or fails identically,
    //    and NEVER reports findings from the deleted file.
    let warm_policy = warm.call_tool_value(
        "run_policy",
        json!({
            "policy_files": ["policies/gone-fn.rqlp"],
            "sources": ["src/gone.rs"],
            "evaluation_date": "2026-11-21"
        }),
    );
    let cold_policy = cold.call_tool_value(
        "run_policy",
        json!({
            "policy_files": ["policies/gone-fn.rqlp"],
            "sources": ["src/gone.rs"],
            "evaluation_date": "2026-11-21"
        }),
    );
    match (&warm_policy, &cold_policy) {
        (Ok(w), Ok(c)) => {
            assert!(
                !w.to_string().contains("probe_gone_fn"),
                "deleted file produced policy finding: {w}"
            );
            assert_eq!(w["findings"], c["findings"], "policy findings diverged");
        }
        (Err(_), Err(_)) => {}
        (w, c) => panic!("run_policy outcome diverged: warm={w:?} cold={c:?}"),
    }

    // 3. Usages of `surviving_target` whose only caller (`src/gone.rs`) was deleted.
    let warm_usages = warm
        .call_tool_value(
            "scan_usages_by_location",
            json!({
                "targets": [{"path": "src/lib.rs", "line": 4, "column": 8}],
                "include_tests": true
            }),
        )
        .expect("warm scan_usages_by_location");
    let cold_usages = cold
        .call_tool_value(
            "scan_usages_by_location",
            json!({
                "targets": [{"path": "src/lib.rs", "line": 4, "column": 8}],
                "include_tests": true
            }),
        )
        .expect("cold scan_usages_by_location");
    assert!(
        !warm_usages.to_string().contains("probe_gone_fn"),
        "deleted caller remained in usages: {warm_usages}"
    );
    assert_eq!(
        warm_usages, cold_usages,
        "scan_usages_by_location diverged from cold build"
    );

    // 4. Summaries of the surrounding `src` directory.
    let warm_summaries = warm
        .call_tool_value("get_summaries", json!({"targets": ["src"]}))
        .expect("warm get_summaries");
    let cold_summaries = cold
        .call_tool_value("get_summaries", json!({"targets": ["src"]}))
        .expect("cold get_summaries");
    assert!(
        !warm_summaries.to_string().contains("gone.rs"),
        "deleted file remained in directory summary: {warm_summaries}"
    );
    assert_eq!(
        warm_summaries, cold_summaries,
        "get_summaries diverged from cold build"
    );
}

#[test]
fn plain_mode_edit_matches_cold_build() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    write(&root, "src/edited.rs", "pub fn probe_alpha_after() {}\n");
    write(&root, "src/listed.rs", "pub fn probe_listed_after() {}\n");
    let commit2 = commit_paths(
        &repo,
        &root,
        &["src/edited.rs", "src/listed.rs"],
        "commit 2",
    );
    checkout_commit(&repo, commit2);

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("update_to_revision");
    assert_six_field_success(&result, commit2, commit1, 2);

    let cold = cold_service(&root);
    assert_eq!(
        search_symbols(&service, "probe_.*"),
        search_symbols(&cold, "probe_.*")
    );
    assert_eq!(
        service
            .call_tool_value("get_summaries", json!({"targets": ["src"]}))
            .unwrap(),
        cold.call_tool_value("get_summaries", json!({"targets": ["src"]}))
            .unwrap(),
    );
}

#[test]
#[hardwon("#15006: same-size edit with restored mtime must be discovered via Git tree diff")]
fn plain_mode_same_size_restored_mtime_edit_matches_cold_build() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    let edited_path = root.join("src/edited.rs");
    let before_mtime = std::fs::metadata(&edited_path).unwrap().modified().unwrap();
    let replacement = "pub fn probe_alpha_beyond() {}\n";
    assert_eq!(
        replacement.len(),
        "pub fn probe_alpha_before() {}\n".len(),
        "must preserve exact byte length"
    );
    write(&root, "src/edited.rs", replacement);
    std::fs::File::options()
        .write(true)
        .open(&edited_path)
        .unwrap()
        .set_modified(before_mtime)
        .unwrap();
    let commit2 = commit_paths(&repo, &root, &["src/edited.rs"], "same-size edit");
    checkout_commit(&repo, commit2);
    std::fs::File::options()
        .write(true)
        .open(&edited_path)
        .unwrap()
        .set_modified(before_mtime)
        .unwrap();

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("update_to_revision");
    assert_six_field_success(&result, commit2, commit1, 1);

    let cold = cold_service(&root);
    let warm_symbols = search_symbols(&service, "probe_alpha_.*");
    assert!(warm_symbols.to_string().contains("probe_alpha_beyond"));
    assert!(!warm_symbols.to_string().contains("probe_alpha_before"));
    assert_eq!(warm_symbols, search_symbols(&cold, "probe_alpha_.*"));
}

#[test]
#[hardwon(
    "#15006: T9 deletion with mod removal must match cold build across symbols, policy, usages, and summaries"
)]
fn plain_mode_deletion_with_mod_removal_matches_cold_build() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    // Confirm caller exists before deletion.
    let before_usages = service
        .call_tool_value(
            "scan_usages_by_location",
            json!({
                "targets": [{"path": "src/lib.rs", "line": 4, "column": 8}],
                "include_tests": true
            }),
        )
        .expect("before usages");
    assert!(before_usages.to_string().contains("probe_gone_fn"));

    std::fs::remove_file(root.join("src/gone.rs")).unwrap();
    write(
        &root,
        "src/lib.rs",
        "pub mod edited;\npub mod listed;\npub fn surviving_target() -> i32 { 1 }\npub fn probe_lib_after() {}\n",
    );
    let commit2 = commit_paths(
        &repo,
        &root,
        &["src/gone.rs", "src/lib.rs"],
        "delete gone + mod",
    );
    checkout_commit(&repo, commit2);

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("update_to_revision");
    assert_six_field_success(&result, commit2, commit1, 2);

    let cold = cold_service(&root);
    compare_deletion_surfaces_with_cold(&service, &cold);
}

#[test]
#[hardwon(
    "#15006: T9 deletion alone must match cold build across symbols, policy, usages, and summaries"
)]
fn plain_mode_deletion_alone_matches_cold_build() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    std::fs::remove_file(root.join("src/gone.rs")).unwrap();
    let commit2 = commit_paths(&repo, &root, &["src/gone.rs"], "delete gone alone");
    checkout_commit(&repo, commit2);

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("update_to_revision");
    assert_six_field_success(&result, commit2, commit1, 1);

    let cold = cold_service(&root);
    compare_deletion_surfaces_with_cold(&service, &cold);
}

#[test]
fn plain_mode_identical_tree_commit_succeeds_with_zero_changed_paths() {
    let (_temp, _root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);
    let head = repo.find_commit(commit1).unwrap();
    let sig = git2::Signature::now("utr", "utr@example.invalid").unwrap();
    let commit2 = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            "identical tree commit",
            &head.tree().unwrap(),
            &[&head],
        )
        .unwrap();

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("identical tree update_to_revision");
    assert_six_field_success(&result, commit2, commit1, 0);
}

#[test]
#[hardwon(
    "#15006: recorded revision provenance must survive pack-activation settling across queries"
)]
fn provenance_survives_pack_settling_across_multiple_updates() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    // Normal query settles pack activation on the initial snapshot.
    assert!(
        search_symbols(&service, "probe_alpha_before")
            .to_string()
            .contains("probe_alpha_before")
    );

    write(&root, "src/edited.rs", "pub fn probe_alpha_v2() {}\n");
    let commit2 = commit_paths(&repo, &root, &["src/edited.rs"], "commit 2");
    checkout_commit(&repo, commit2);
    let r2 = service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("first update_to_revision after query settling");
    assert_six_field_success(&r2, commit2, commit1, 1);

    // Run another normal query (settles pack activation on commit 2).
    assert!(
        search_symbols(&service, "probe_alpha_v2")
            .to_string()
            .contains("probe_alpha_v2")
    );

    write(&root, "src/edited.rs", "pub fn probe_alpha_v3() {}\n");
    let commit3 = commit_paths(&repo, &root, &["src/edited.rs"], "commit 3");
    checkout_commit(&repo, commit3);
    let r3 = service
        .call_tool_value("update_to_revision", json!({"to": commit3.to_string()}))
        .expect("second update_to_revision after query settling");
    assert_six_field_success(&r3, commit3, commit2, 1);

    let cold = cold_service(&root);
    assert_eq!(
        search_symbols(&service, "probe_.*"),
        search_symbols(&cold, "probe_.*")
    );
}

#[test]
fn refuses_gitattributes_change_in_diff() {
    let (_temp, root, repo, service) = init_workspace();
    write(&root, ".gitattributes", "*.rs text\n");
    let commit2 = commit_paths(&repo, &root, &[".gitattributes"], "add gitattributes");
    checkout_commit(&repo, commit2);

    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit2.to_string()})),
        "configuration_changed",
        false,
    );
    assert!(
        search_symbols(&service, "probe_alpha_before")
            .to_string()
            .contains("probe_alpha_before")
    );
}

#[test]
fn refuses_core_autocrlf_change() {
    let (_temp, root, repo, service) = init_workspace();
    git_cmd(&root, &["config", "core.autocrlf", "true"]);
    let head = head_oid(&repo);

    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": head.to_string()})),
        "configuration_changed",
        false,
    );
}

#[test]
fn refuses_ignored_packs_json_edit() {
    let (_temp, root, repo, service) = init_workspace();
    write(&root, ".gitignore", ".bifrost/\n");
    let commit2 = commit_paths(&repo, &root, &[".gitignore"], "ignore .bifrost");
    checkout_commit(&repo, commit2);
    service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("advance to commit2");

    // Create a Git-ignored `.bifrost/packs.json` — must refuse `configuration_changed`.
    write(&root, ".bifrost/packs.json", "{\"packs\":[]}\n");
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit2.to_string()})),
        "configuration_changed",
        false,
    );
}

#[test]
#[hardwon(
    "#21120: lazy resolution preparation must read the snapshot blob, not a dirty working tree"
)]
fn refuses_dirty_file_in_plain_mode() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);
    write(&root, "src/edited.rs", "pub fn dirty_edit() {}\n");

    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit1.to_string()})),
        "worktree_dirty",
        false,
    );
    assert!(
        search_symbols(&service, "probe_alpha_before")
            .to_string()
            .contains("probe_alpha_before")
    );
}

#[test]
#[hardwon(
    "#21120: lazy resolution preparation must read the snapshot's selected blob, not HEAD's blob for the path or the dirty working tree"
)]
fn dirty_uncommitted_snapshot_source_prepares_from_selected_blob() {
    // `src/edited.rs` is tracked by commit 1, but the service builds while it
    // carries uncommitted content, so the snapshot blob is in no Git object.
    // HEAD still has a different blob for this path and the working tree is
    // edited again after the snapshot. The generation retains and
    // hash-verifies its own bytes, so resolution must prepare
    // `probe_dirty_snapshot_before`, never HEAD's `probe_alpha_before` or the
    // live `probe_dirty_snapshot_after`.
    let (_temp, root, _repo, service) = init_workspace_with_extra_files(&[(
        "src/edited.rs",
        "pub fn probe_dirty_snapshot_before() {}\n",
    )]);
    write(
        &root,
        "src/edited.rs",
        "pub fn probe_dirty_snapshot_after() {}\n",
    );
    let found = search_symbols(&service, "probe_dirty_snapshot_before");
    assert_eq!(
        found["total_files"], 1,
        "the snapshot's uncommitted blob must resolve: {found}"
    );
    assert_eq!(
        found["files"][0]["path"], "src/edited.rs",
        "unexpected file: {found}"
    );
    assert_eq!(
        found["files"][0]["functions"][0]["symbol"],
        "utr_fixture.edited.probe_dirty_snapshot_before",
        "unexpected symbol: {found}"
    );
    let head_blob = search_symbols(&service, "probe_alpha_before");
    assert_eq!(
        head_blob["total_files"], 0,
        "resolution must not prepare HEAD's blob by path: {head_blob}"
    );
    let live = search_symbols(&service, "probe_dirty_snapshot_after");
    assert_eq!(
        live["total_files"], 0,
        "resolution must not prepare the edited working tree: {live}"
    );
}

#[test]
fn refuses_head_mismatch() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);
    write(&root, "src/edited.rs", "pub fn probe_alpha_after() {}\n");
    let commit2 = commit_paths(&repo, &root, &["src/edited.rs"], "commit 2");
    checkout_commit(&repo, commit1);

    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit2.to_string()})),
        "head_mismatch",
        false,
    );
}

#[test]
fn refuses_after_update_paths_clears_recorded_revision() {
    let (_temp, root, repo, service) = init_workspace();
    write(&root, "src/edited.rs", "pub fn probe_alpha_after() {}\n");
    let commit2 = commit_paths(&repo, &root, &["src/edited.rs"], "commit 2");
    checkout_commit(&repo, commit2);
    std::thread::sleep(std::time::Duration::from_millis(2100));

    service
        .call_tool_value("update_paths", json!({"paths": ["src/edited.rs"]}))
        .expect("update_paths");

    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit2.to_string()})),
        "recorded_revision_unknown",
        false,
    );
}

#[test]
fn refuses_missing_commit_invalid_sha_and_annotated_tag() {
    let (_temp, _root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    // Invalid (non-40-hex) `to`.
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": "HEAD"})),
        "revision_not_found",
        false,
    );

    // Nonexistent 40-hex commit SHA.
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": "0".repeat(40)})),
        "revision_not_found",
        false,
    );

    // Annotated tag OID pointing to commit1 must NOT be peeled.
    let sig = git2::Signature::now("utr", "utr@example.invalid").unwrap();
    let target = repo
        .find_object(commit1, Some(git2::ObjectType::Commit))
        .unwrap();
    let tag_oid = repo
        .tag("v1", &target, &sig, "annotated tag", false)
        .unwrap();
    assert_ne!(tag_oid, commit1);
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": tag_oid.to_string()})),
        "revision_not_found",
        false,
    );
}

#[test]
fn refuses_gitlink_submodule_in_index() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    git_cmd(
        &root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{commit1},submod"),
        ],
    );
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit1.to_string()})),
        "submodule_present",
        false,
    );
}

#[test]
fn refuses_skip_worktree_entry() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    git_cmd(&root, &["update-index", "--skip-worktree", "src/listed.rs"]);
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit1.to_string()})),
        "selective_checkout",
        false,
    );
}

#[test]
fn refuses_assume_unchanged_entry() {
    let (_temp, root, repo, service) = init_workspace();
    let commit1 = head_oid(&repo);

    git_cmd(
        &root,
        &["update-index", "--assume-unchanged", "src/listed.rs"],
    );
    assert_refused(
        service.call_tool_value("update_to_revision", json!({"to": commit1.to_string()})),
        "status_unknown",
        false,
    );
}

#[test]
#[hardwon(
    "#15006: Git-ignored .bifrostignore edit with identical tree must update membership to match cold build"
)]
fn ignored_bifrostignore_edit_with_identical_tree_matches_cold_build() {
    let (_temp, root, repo, service) = init_workspace();
    write(&root, ".gitignore", ".bifrostignore\n");
    let commit2 = commit_paths(&repo, &root, &[".gitignore"], "ignore .bifrostignore");
    checkout_commit(&repo, commit2);
    service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("advance to commit2");

    // Edit Git-ignored `.bifrostignore` to exclude `src/listed.rs`, and create
    // an identical-tree commit.
    write(&root, ".bifrostignore", "src/listed.rs\n");
    let head = repo.find_commit(commit2).unwrap();
    let sig = git2::Signature::now("utr", "utr@example.invalid").unwrap();
    let commit3 = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            "identical tree with ignored .bifrostignore",
            &head.tree().unwrap(),
            &[&head],
        )
        .unwrap();

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit3.to_string()}))
        .expect("update_to_revision with ignored .bifrostignore edit");
    assert_six_field_success(&result, commit3, commit2, 0);

    let cold = cold_service(&root);
    let warm_listed = search_symbols(&service, "probe_listed_.*");
    assert!(
        !warm_listed.to_string().contains("probe_listed_before"),
        ".bifrostignore exclusion must remove src/listed.rs: {warm_listed}"
    );
    assert_eq!(warm_listed, search_symbols(&cold, "probe_listed_.*"));
}

#[test]
#[hardwon(
    "#15006: Git-ignored .cargo/config.toml creation/edit must be detected via revalidation and match cold build"
)]
fn ignored_cargo_config_edit_matches_cold_build() {
    let (_temp, root, repo, service) = init_workspace();
    write(&root, ".gitignore", ".cargo/\n");
    let commit2 = commit_paths(&repo, &root, &[".gitignore"], "ignore .cargo/");
    checkout_commit(&repo, commit2);
    service
        .call_tool_value("update_to_revision", json!({"to": commit2.to_string()}))
        .expect("advance to commit2");

    // Create a Git-ignored `.cargo/config.toml` that was previously probed absent.
    write(
        &root,
        ".cargo/config.toml",
        "[build]\nrustflags = [\"--cfg\", \"utr_custom_cfg\"]\n",
    );
    let head = repo.find_commit(commit2).unwrap();
    let sig = git2::Signature::now("utr", "utr@example.invalid").unwrap();
    let commit3 = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            "identical tree after ignored .cargo/config.toml creation",
            &head.tree().unwrap(),
            &[&head],
        )
        .unwrap();

    let result = service
        .call_tool_value("update_to_revision", json!({"to": commit3.to_string()}))
        .expect("update_to_revision with ignored .cargo/config.toml");
    assert_six_field_success(&result, commit3, commit2, 0);

    let cold = cold_service(&root);
    assert_eq!(
        search_symbols(&service, "probe_.*"),
        search_symbols(&cold, "probe_.*")
    );
}

#[test]
fn update_to_revision_wire_result_and_refusal_envelope_match_contract() {
    let temp = tempfile::tempdir().expect("workspace");
    let root = temp.path().canonicalize().expect("absolute root");
    let repo = git2::Repository::init(&root).expect("git init");
    write(
        &root,
        "Cargo.toml",
        "[package]\nname = \"wire_utr\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&root, "src/lib.rs", "pub fn wire_before() {}\n");
    let commit1 = commit_paths(&repo, &root, &["Cargo.toml", "src/lib.rs"], "commit 1");
    precreate_default_store(&root);
    std::thread::sleep(std::time::Duration::from_millis(2100));

    let ignore_home = crate::common::ignore_home::IsolatedChildIgnoreHome::new();
    let mut command = crate::common::mcp_server::mcp_server_command(
        crate::common::mcp_server::mcp_server_binary(),
        &root,
        "workspace|symbol",
        &[],
        &[("BIFROST_MCP_FILE_WATCHER", "off")],
    );
    ignore_home.apply(&mut command);
    let mut child = command.spawn().expect("spawn mcp server");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut stderr = DrainedStderr::spawn(child.stderr.take().unwrap());
    initialize_session(&mut stdin, &mut reader, &mut stderr);

    let listed = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
    );
    let tools = listed["result"]["tools"].as_array().unwrap();
    let descriptor = tools
        .iter()
        .find(|tool| tool["name"] == "update_to_revision")
        .expect("update_to_revision descriptor");
    assert_eq!(descriptor["annotations"]["readOnlyHint"], false);
    let schema_props = descriptor["outputSchema"]["properties"]
        .as_object()
        .expect("outputSchema properties");
    assert!(
        !schema_props.contains_key("analyzed_files"),
        "outputSchema must not include analyzed_files: {descriptor}"
    );
    for key in [
        "ok",
        "revision",
        "previous_revision",
        "worktree",
        "dirty_paths",
        "changed_paths",
    ] {
        assert!(
            schema_props.contains_key(key),
            "outputSchema missing {key}: {descriptor}"
        );
    }

    // Wait for both the source snapshot and its deferred pack replacement.
    // The revision fence correctly refuses a snapshot change during preflight.
    for attempt in 0..100 {
        let status = call_tool(
            &mut stdin,
            &mut reader,
            &mut stderr,
            10 + attempt,
            "get_active_workspace",
            json!({}),
        );
        let readiness = &status["result"]["structuredContent"];
        if readiness["analyzer_ready"] == true && readiness["semantic_packs_ready"] == true {
            break;
        }
        assert!(attempt < 99, "initial workspace did not settle: {status}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    // Commit 2 and advance via wire `update_to_revision`.
    write(&root, "src/lib.rs", "pub fn wire_after() {}\n");
    let commit2 = commit_paths(&repo, &root, &["src/lib.rs"], "commit 2");
    checkout_commit(&repo, commit2);
    let updated = call_tool(
        &mut stdin,
        &mut reader,
        &mut stderr,
        200,
        "update_to_revision",
        json!({"to": commit2.to_string()}),
    );
    assert_eq!(updated["result"]["isError"], false, "{updated}");
    assert_structured_content_matches_advertised_schema(tools, "update_to_revision", &updated);
    assert_six_field_success(&updated["result"]["structuredContent"], commit2, commit1, 1);

    // Dirty tree refusal returns `isError: true` with `_meta["io.bifrost/incomplete"]`
    // carrying both the stable reason and `retryable: false`.
    write(&root, "src/lib.rs", "pub fn wire_dirty() {}\n");
    let refused = round_trip(
        &mut stdin,
        &mut reader,
        &mut stderr,
        crate::common::mcp_wire::tool_call_request(
            201,
            "update_to_revision",
            json!({"to": commit2.to_string()}),
        ),
    );
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let incomplete = &refused["result"]["_meta"]["io.bifrost/incomplete"];
    assert_eq!(
        incomplete["completion"]["reasons"],
        json!(["worktree_dirty"]),
        "{refused}"
    );
    assert_eq!(incomplete["retryable"], false, "{refused}");

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[hardwon(
    "#5321: first search_symbols request and warmed request reported different history notes"
)]
#[test]
fn search_symbols_history_warm_note_and_stable_payload() {
    use brokk_bifrost_analysis::analyzer::AnalyzerConfig;
    use brokk_bifrost_core::analyzer::project::FilesystemProject;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use std::sync::Arc;
    use std::time::Duration;

    // The in-process service reads the process-wide `HOME`, which sibling
    // tests swap; hold a private one so all calls see the same `HOME`.
    let _ignore_home = crate::common::ignore_home::IsolatedIgnoreHome::new();
    for kind in ["git", "nongit", "promisor", "truncated"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        write(root, "src/lib.rs", "pub fn probe_history_symbol() {}\n");
        if kind == "truncated" {
            write(root, "src/other.rs", "pub fn probe_history_symbol() {}\n");
        }
        if kind != "nongit" {
            let repo = git2::Repository::init(root).unwrap();
            let paths: &[&str] = if kind == "truncated" {
                &["src/lib.rs", "src/other.rs"]
            } else {
                &["src/lib.rs"]
            };
            commit_paths(&repo, root, paths, "fixture");
            if kind == "promisor" {
                repo.remote("origin", "https://example.invalid/repo.git")
                    .unwrap();
                repo.config()
                    .unwrap()
                    .set_bool("remote.origin.promisor", true)
                    .unwrap();
            }
        }
        let project = Arc::new(FilesystemProject::new(root.to_path_buf()).unwrap());
        let service = SearchToolsService::new_manual_ephemeral_footgun_for_project(
            project,
            AnalyzerConfig::default(),
        )
        .unwrap();
        let call = || {
            service
                .call_tool_output_with_cancellation(
                    "search_symbols",
                    if kind == "truncated" { json!({"patterns": ["probe_history_symbol"], "include_tests": true, "limit": 1}) } else { json!({"patterns": ["probe_history_symbol"], "include_tests": true}) },
                    Default::default(),
                    Some(&CancellationToken::default()),
                )
                .unwrap()
                .into_value()
        };
        let first = call();
        assert!(first["total_files"].as_u64().unwrap() > 0, "{first}");
        match kind {
            "git" | "truncated" => assert!(
                first["note"].as_str().unwrap().contains("still loading"),
                "{first}"
            ),
            "promisor" => assert!(
                first["note"].as_str().unwrap().contains("was unavailable"),
                "{first}"
            ),
            _ => assert!(first.get("note").is_none(), "{first}"),
        }
        if kind == "truncated" {
            assert_eq!(first["total_files"], 2, "{first}");
            assert!(
                first["note"]
                    .as_str()
                    .unwrap()
                    .contains("Showing 1 of 2 matching files"),
                "{first}"
            );
        }
        assert!(
            brokk_bifrost_tools::relevance::wait_for_scheduled_commit_history_warm(
                root,
                Duration::from_secs(60)
            )
        );
        let second = call();
        let third = call();
        assert_eq!(second, third);
        if kind == "truncated" {
            assert!(
                second["note"]
                    .as_str()
                    .unwrap()
                    .contains("Showing 1 of 2 matching files"),
                "{second}"
            );
            assert!(
                !second["note"].as_str().unwrap().contains("Commit-history"),
                "{second}"
            );
        } else if kind != "promisor" {
            assert!(second.get("note").is_none(), "{second}");
        } else {
            assert!(
                second["note"].as_str().unwrap().contains("was unavailable"),
                "{second}"
            );
        }
    }
}
